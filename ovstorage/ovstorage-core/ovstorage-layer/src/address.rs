// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Address canonicalization for the layer chain.
//!
//! Addresses are RFC 3986 [`url::Url`]s. The `url` crate guarantees a lot on
//! parse — it always lowercases the scheme, percent-encodes components, and for
//! its *special* schemes (http/https/ws/wss/ftp/file) also lowercases the host,
//! strips default ports, and resolves `.`/`..` path segments. But ovstorage's
//! addressing schemes (`s3`, `omniverse`, `nucleus`, …) are **non-special**, and
//! for those the crate lowercases only the scheme: it leaves the **host case**
//! as the caller typed it (`omniverse://SERVER` stays `SERVER`). RFC 3986 §6.2.2.1
//! makes the host case-insensitive, so two spellings that differ only in host
//! case are the same address — but to a layer doing string-prefix routing or
//! cache-key identity they would look different.
//!
//! [`canonicalize`] closes that gap (it lowercases the host) plus the
//! ovstorage-specific empty-authority-path rule below. It is the single source
//! of truth for both, applied at two boundaries so that **every layer in a
//! [`Stack`](crate::Stack) sees a canonical URL spelling** — the precondition
//! the alias wrappers, the caches (cache-key identity), and the router all rely
//! on:
//!
//! - at the string → [`Url`] boundary, by the host's URL parser (the
//!   `ovstorage-plugin` `address::parse` entry point delegates here); and
//! - at the [`Stack`](crate::Stack) entry, where [`Stack`](crate::Stack)
//!   canonicalizes every address-bearing request before delegating to its root
//!   layer — so a caller driving the `Stack` API directly (e.g. through the C
//!   ABI) cannot bypass the contract.
//!
//! The path is normalized too, and that rule carries the weight: escapes are
//! decoded to bytes, dot segments are resolved, and the result is re-encoded so
//! that no byte can be decoded a second time. Two spellings of one key
//! therefore become one address at construction, and every site downstream —
//! router, authorization matcher, cache, backend key derivation — compares a
//! single spelling without knowing anything about percent-encoding.
//!
//! Raw characters keep the WHATWG normalization `Url::parse` already applied
//! (`\` → `/` on special schemes, TAB/LF/CR stripping, the `file:` drive-letter
//! rewrite). Escaped characters are decoded exactly once and re-escaped so they
//! can never be decoded again. `/` is deliberately absent from the encode set:
//! a decoded `%2F` *becomes* a separator, which is what lets a dot segment
//! hiding behind one resolve.

use percent_encoding::{AsciiSet, CONTROLS, percent_decode, percent_encode};
use url::Url;

/// `PATH` plus `%` and `\`.
///
/// The first ten members are the `url` crate's own `PATH` set, which
/// [`Url::set_path`] re-applies — listing them here keeps the string handed to
/// the setter a fixed point, so the setter has nothing left to rewrite. The
/// crate's set is not stable across releases: `url` 2.5.9 added `^`, following
/// the URL Standard's path percent-encode set. A member missing here makes the
/// setter rewrite a canonical path, so `join_relative_bytes` reads the change as
/// an unrepresentable key and refuses it — `a^b` stopped being listable until
/// `^` was added. `canonical_form_survives_a_string_round_trip` and
/// `the_canonical_path_set_covers_the_url_crate_path_set` catch the next one.
///
/// The two additions are what the crate will not do for us:
///
/// - `%` — [`Url::set_path`] takes serialized URL syntax, so it treats a `%` as
///   the caller's escape introducer and leaves it bare. Without this the
///   canonical form would peel one escape layer per pass and an address would
///   degrade on every round trip.
/// - `\` — the crate rewrites a raw `\` to `/` for special schemes including
///   `file:`, with no platform gate, so a decoded `%5C` would silently name a
///   different file **on a platform where `\` is not a separator**. On Windows
///   it is one, so keeping it escaped preserves the address but leaves the
///   matcher blind to an equivalence the OS honours — §7.3's gap, closed in the
///   matcher rather than here, because `canonicalize` must not vary by host.
const CANONICAL_PATH: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'#')
    .add(b'?')
    .add(b'^')
    .add(b'{')
    .add(b'}')
    .add(b'%')
    .add(b'\\');

/// [`CANONICAL_PATH`] plus `|`, for a `file:` path with no authority.
///
/// [`Url::set_path`] reads a leading `C|` segment of a `file:` path as a
/// Windows drive letter and rewrites it to `C:` — on every platform, and with
/// the `|` spelling surviving `Url::parse` intact, so the rewrite happens on the
/// canonicalizer's own setter call *(executed)*:
///
/// ```text
/// Url::parse("file:///C|/x")            -> file:///C|/x
/// then set_path("/C|/x")                -> file:///C:/x   a different Linux file
/// ```
///
/// Escaping keeps the byte as data, so the rewrite has no trigger to fire on.
///
/// **`:` is deliberately absent**, which is what makes `file:///C:/data/x` the
/// canonical spelling of a Windows path rather than `file:///C%3A/data/x`. The
/// rewrite `:` triggers is a different one — the parser *discards the host* of a
/// `file:` URL whose first path segment is a drive letter — and it needs an
/// authority to discard. When there is one, [`CANONICAL_FILE_SHARE_PATH`]
/// applies instead.
///
/// The set is scoped to `file:` deliberately: a sweep over `s3`, `gs`,
/// `omniverse`, `azure`, `http` and `https` found the rewrite fires on none of
/// them *(executed)*.
const CANONICAL_FILE_PATH: &AsciiSet = &CANONICAL_PATH.add(b'|');

/// [`CANONICAL_FILE_PATH`] plus `:`, for a `file:` path that has an authority.
///
/// A `file:` URL with a host whose first path segment is a Windows drive letter
/// has **two readings**. `url` 2.5.8, and the URL Standard text it followed,
/// discard the host: `file://server/C:/x` parses to `file:///C:/x`, a local
/// disk. `url` 2.5.9 keeps it: the same string parses to `file://server/C:/x`
/// *(executed, both)*. An address crosses a string boundary on every hop, and
/// the parser on the far side of one is not necessarily ours, so the spelling
/// names a remote share to one reader and a local disk to the next.
/// [`file_share_names_drive_letter`] refuses it on sight, without asking which
/// reading this parser takes.
///
/// What every reader agrees on is the **escaped** spelling:
/// `file://server/C%3A/data.txt` is a share named `server` with a first
/// directory called `C:`, because no parser reads `C%3A` as a drive letter.
/// Decoding it here and re-encoding without `:` would hand the drive letter back
/// and build the ambiguous spelling out of an unambiguous one:
///
/// ```text
/// file://server/C%3A/data.txt   decoded and re-encoded without `:`
///   -> string file://server/C:/data.txt   a local disk to url 2.5.8,
///                                         and refused on re-entry here
/// ```
///
/// Escaping `:` where an authority exists removes the trigger; where there is
/// none there is nothing to lose, and [`CANONICAL_FILE_PATH`] leaves the drive
/// letter readable.
const CANONICAL_FILE_SHARE_PATH: &AsciiSet = &CANONICAL_FILE_PATH.add(b':');

/// The path escape set for an address, chosen by scheme and by whether the
/// address has a HOST — not merely an authority. `file:///tmp/a:b` has an
/// authority and no host, and there is nothing for the drive-letter rewrite to
/// discard, so it takes the local set.
///
/// Both callers — [`canonicalize`] on the parse side and
/// [`encode_canonical_path`] on the emit side — must choose identically, or an
/// emitted address fails its own round-trip check.
fn canonical_path_set(url: &Url) -> &'static AsciiSet {
    match (url.scheme(), url.host_str()) {
        ("file", Some(_)) => CANONICAL_FILE_SHARE_PATH,
        ("file", None) => CANONICAL_FILE_PATH,
        _ => CANONICAL_PATH,
    }
}

/// Resolve `.` and `..` segments, per RFC 3986 §5.2.4.
///
/// Operates on raw bytes: the input is a percent-decoded path, which need not
/// be valid UTF-8, and no step of the algorithm inspects anything but `/` and
/// `.`.
///
/// An empty segment is a segment, exactly as a browser reads one: `a//../b`
/// spends its `..` on the empty segment and names `a/b`. The address pipeline
/// ([`normalize_url_path`]) runs this first and collapses separator runs after,
/// so the backend is handed the node this function chose.
///
/// The crate's own resolution would do this, but relying on it is incompatible
/// with requiring [`Url::set_path`] to be a no-op — if the setter is the thing
/// resolving segments then it changes the path, and the postcondition rejects
/// every address containing one. Resolving first is what makes the two
/// consistent.
///
/// A `..` that would climb above the root is discarded, as §5.2.4 says; use
/// [`remove_dot_segments_checked`] where that climb must be refused instead.
fn remove_dot_segments(input: &[u8]) -> Vec<u8> {
    remove_dot_segments_checked(input, false).0
}

/// [`remove_dot_segments`], also reporting whether a `..` tried to climb above
/// the root: past the leading `/`, out of a rootless path, or — when
/// `drive_is_root`, for `file:` — past a leading Windows drive segment (`C:` or
/// `C|`), which is the root on the platform where it means anything and which
/// such a `..` therefore leaves in place.
fn remove_dot_segments_checked(input: &[u8], drive_is_root: bool) -> (Vec<u8>, bool) {
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut rest = input;
    let mut escapes_root = false;
    // At the root a `..` is discarded, which pins a drive letter the way
    // Windows and the URL Standard do; anywhere else it pops a segment.
    let climb = |out: &mut Vec<u8>, escapes_root: &mut bool| {
        let first = out.strip_prefix(b"/").unwrap_or(out);
        if out.is_empty()
            || (drive_is_root
                && matches!(first, [letter, b':' | b'|'] if letter.is_ascii_alphabetic()))
        {
            *escapes_root = true;
        } else {
            truncate_last_segment(out);
        }
    };

    while !rest.is_empty() {
        // The `/./` and `/../` arms consume only the dot segment and leave the
        // leading `/` in `rest`, which is the RFC's "replace the prefix with
        // `/`" without needing to prepend to a slice.
        if rest.starts_with(b"../") {
            escapes_root = true;
            rest = &rest[3..];
        } else if rest.starts_with(b"./") || rest.starts_with(b"/./") {
            // RFC 3986 §5.2.4 states these as two rules — drop a leading `./`,
            // and replace `/./` with `/`. Both advance two bytes: the second
            // consumes only `/.` and leaves its `/` in place as the replacement.
            rest = &rest[2..];
        } else if rest == b"/." {
            rest = &rest[..1];
        } else if rest.starts_with(b"/../") {
            rest = &rest[3..];
            climb(&mut out, &mut escapes_root);
        } else if rest == b"/.." {
            rest = &rest[..1];
            climb(&mut out, &mut escapes_root);
        } else if rest == b"." || rest == b".." {
            escapes_root |= rest == b"..";
            rest = b"";
        } else {
            // Move the first segment — the leading `/`, if any, plus everything
            // up to but not including the next `/` — across to the output.
            let after_leading_slash = usize::from(rest.first() == Some(&b'/'));
            let end = rest[after_leading_slash..]
                .iter()
                .position(|byte| *byte == b'/')
                .map_or(rest.len(), |offset| after_leading_slash + offset);
            out.extend_from_slice(&rest[..end]);
            rest = &rest[end..];
        }
    }

    (out, escapes_root)
}

/// Drop the last segment of `out`, and the `/` that precedes it.
fn truncate_last_segment(out: &mut Vec<u8>) {
    match out.iter().rposition(|byte| *byte == b'/') {
        Some(slash) => out.truncate(slash),
        None => out.clear(),
    }
}

/// Percent-encode `bytes` as a canonical URL path component.
///
/// This is the emit-side half of [`canonicalize`]: the same escape set, applied
/// where a backend key becomes an address instead of where an address is
/// normalized. Sharing it is the point — `Url::set_path` does not escape `%`,
/// so a key containing a literal one is otherwise handed back as an address
/// whose `%` is re-read as an escape introducer, and the caller resolves a
/// different object:
///
/// ```text
/// key "dir/a%2Fb"  emitted as  s3://b/dir/a%2Fb    re-derives to "dir/a/b"    WRONG
///                              s3://b/dir/a%252Fb  re-derives to "dir/a%2Fb"  right
/// ```
///
/// `/` is deliberately absent from the set, so a separator in the key stays a
/// separator. A key with a `/` *inside* a segment is therefore not expressible
/// as an address — the same accepted limitation as `%2F` on the parse side.
///
/// The set is chosen from `base`, the address the key is being appended to,
/// rather than from its scheme alone: a `file:` address escapes `:` only where
/// it has an authority to lose — escaping the drive designator is what keeps a
/// `file://server/C%3A/…` share from re-parsing as a local disk — and an
/// emitter that chose the other set would build an address that
/// [`canonicalize`] immediately rewrites.
#[must_use]
pub fn encode_canonical_path(base: &Url, bytes: &[u8]) -> String {
    percent_encode(bytes, canonical_path_set(base)).collect()
}

/// True when [`canonicalize`] would leave `url` naming the same node.
///
/// This is the predicate for validating an address a plugin or a server
/// **returned**, where normalizing would retarget the claim rather than
/// normalize it. Malformed host, userinfo and query escapes are refused;
/// otherwise their RFC 3986 syntax normalization leaves the node alone.
/// The path pipeline (`normalize_url_path`) must additionally leave the
/// decoded path unchanged. Host case folding, giving an empty authority path
/// a `/`, dropping the fragment, and re-encoding to the canonical escape set
/// all leave the node alone, so a returned address is not refused for them.
///
/// What it cannot see is emitter fidelity — whether the address names the key
/// the plugin meant. A plugin whose literal key is `a%2Fb` must emit
/// `a%252Fb`; if it emits `a%2Fb` that address unambiguously means the key
/// `a/b`, and the host has no way to know the difference because the original
/// key never crosses the boundary. That obligation is the plugin's, asserted by
/// conformance.
#[must_use]
pub fn canonicalize_preserves_node(url: &Url) -> bool {
    if url.cannot_be_a_base()
        || !components_have_valid_escapes(url)
        || !file_normalization_preserves_authority(url)
    {
        return false;
    }
    let decoded = percent_decode(url.path().as_bytes()).collect::<Vec<u8>>();
    resolve_canonical_path_bytes(
        url.path().as_bytes(),
        url.has_authority(),
        url.scheme(),
        url_drive_is_root(url),
    )
    .is_ok_and(|resolved| resolved == decoded)
}

/// True when `Url::parse` leaves `raw`'s AUTHORITY where its spelling puts it.
///
/// The narrow half of [`parsing_preserves_node`], separated so a caller whose
/// only hazard is the authority can ask for exactly that. A **configuration**
/// address is such a caller: normalizing its path is the point — that is what
/// parsing it is for — while destroying its authority silently rehomes it.
///
/// Two rewrites move an authority, and neither is visible in the parsed form:
///
/// - **Discard.** For `file:`, a first path segment that is a Windows drive
///   letter makes a parser that follows the older URL Standard text drop the
///   host: under `url` 2.5.8 both `file://server/C:/x` and `file://server/C|/x`
///   parse to `file:///C:/x`, so a remote share is renamed to a local disk.
///   `url` 2.5.9 keeps the host, which does not make the spelling safe — it
///   makes it mean two things, depending on who parses it next. So this is
///   decided from the SHAPE, by [`file_share_names_drive_letter`], and not by
///   comparing the raw authority with whatever this parser produced: a share
///   whose first segment reads as a drive letter (`C:`, `C|`, and the escaped
///   `%43:` / `%43|`, since `%43` is an unreserved `C`) is refused. Only the
///   escaped colon, `C%3A`, is a directory name every reader agrees on.
///   `file://server/x` keeps its host, so this refuses the shape and not the
///   scheme. [`canonicalize`] blocks the same shape from the other side by
///   escaping `:` in the path of a `file:` URL that has an authority.
/// - **Fill.** An empty raw authority is `://` followed straight by what reads
///   as the path, and on the schemes that skip the extra slash the first
///   segment becomes the authority: measured, `https:///evil.example.com/x`
///   parses to `https://evil.example.com/x`, while `s3:///evil.example.com/x`
///   and `file:///tmp/x` keep their empty authority. Which schemes do this is
///   asked of the parser rather than enumerated: `file:` is a WHATWG special
///   scheme that does NOT skip, so the special-scheme list would be the wrong
///   list.
///
/// **A spelling the parser reads as having no authority is preserved**, which
/// is what makes this usable where the whole predicate is not: `file:/data/`
/// has nothing for either rewrite to move, and it is a published spelling of a
/// file root (`docs/public/plugin-storage/plugin-file.md`).
///
/// "The parser reads as" is doing work there, and it is the one thing a caller
/// must not simplify to "does not spell `scheme://`". On a folding scheme a raw
/// `\` decides where the authority begins, so `file:\\server\C:\data\` — the
/// spelling a Windows operator writes for a UNC share — has an authority, loses
/// it, and contains no `//` for a raw scan to find. That case is answered
/// before the scan, not by it.
///
/// **Only the `\` that decides an authority is answered that way**, never every
/// `\` in the address. A backslash inside the PATH is folded to `/` and moves
/// nothing this predicate speaks for: `file:///C:\data\` and `file:///C:/data/`
/// parse to one URL with no host at all, and the first is what a Windows
/// operator writes for a local root. Refusing it would reject a working
/// configuration — and would report a lost authority for an address that never
/// spelled one.
///
/// **Neither rewrite is scoped to `file:`.** Asking the parser rather than the
/// scheme is what makes that safe: `s3://:@/x` spells an authority and parses
/// to `s3:///x`, losing it, which is the same destruction the drive letter
/// performs on a scheme that has no drive letters.
///
/// `localhost` is excluded because the parser drops THAT authority by design,
/// not as a side effect: `file://localhost/tmp/x` and `file:///tmp/x` are the
/// same local file, the URL Standard says so, and the file backend accepts the
/// spelling. Refusing it would reject a working configuration on a form that
/// backend itself supports.
#[must_use]
pub fn parsing_preserves_authority(raw: &str) -> bool {
    // A byte the parser DELETES is answered before anything scans for
    // structure, because deleting one moves every boundary the scan is looking
    // for. `Url::parse` removes every ASCII TAB, LF and CR and trims C0
    // controls and spaces from both ends, so a raw scan reads a different
    // string from the one the parser reads. Measured on `url` 2.5.8, and this
    // is the whole guard defeated rather than a cosmetic difference:
    //
    //     file:/<TAB>/server/C:/data/  -> file:///C:/data/       host DESTROYED
    //     file:/<TAB>\\server\C:\data\ -> file:///C:/data/       host DESTROYED
    //     <SP>file:\\server\C:\data\   -> file:///C:/data/       host DESTROYED
    //
    // `url` 2.5.9 parses all three to `file://server/C:/data/`, keeping the
    // host; the drive letter under it is refused on its shape by
    // `file_share_names_drive_letter` instead. The whitespace clause still
    // answers first, because the bytes it deletes move boundaries either way.
    //
    // The last also hides the SCHEME: `split_once(':')` reads `" file"`, which
    // is not on the folding list, so every clause below is skipped. There is no
    // spelling to lose — the parser was going to delete the byte either way, so
    // an address that means to carry one must escape it (`%09`), and the
    // `file` backend's plain-path form escapes it for the operator.
    if raw
        .bytes()
        .any(|byte| matches!(byte, b'\t' | b'\n' | b'\r'))
        || raw.starts_with(|c: char| c.is_ascii() && c as u8 <= b' ')
        || raw.ends_with(|c: char| c.is_ascii() && c as u8 <= b' ')
    {
        return false;
    }
    // A raw `\` on a folding scheme is answered FIRST, because the fold is what
    // decides where the authority is — so it can create one, move one, or hide
    // one from the raw scan entirely. Measured on `url` 2.5.8, all four with no
    // literal `//` for `raw_authority` to find:
    //
    //     file:\\server\C:\data\   -> file:///C:/data/            host DESTROYED
    //     file:/\server/C:/data/   -> file:///C:/data/            host DESTROYED
    //     file:\\server\share\x    -> file://server/share/x       host CREATED
    //     https:/\evil.example.com/x -> https://evil.example.com/x  host CREATED
    //
    // The first is what a Windows operator writes for a UNC share, and without
    // this clause it reached the drive-letter discard with `raw_authority`
    // reporting `None` — read as "no authority to lose" when the authority is
    // exactly what was lost. `url` 2.5.9 parses the two DESTROYED rows to
    // `file://server/C:/data/` instead, which `file_share_names_drive_letter`
    // also refuses; the CREATED rows are unchanged.
    if let Some((scheme, rest)) = raw.split_once(':')
        && scheme_folds_backslash(scheme)
        && backslash_decides_authority(rest)
    {
        return false;
    }
    let Some(authority) = raw_authority(raw) else {
        // No `//` for the raw scan to find. That is NOT "no authority to
        // move": on a scheme that skips the extra slash, one leading separator
        // is enough for the parser to read the first path segment as a host —
        // measured, `https:/evil.example.com/x` and `https:\evil.example.com/x`
        // both parse with host `evil.example.com`, out of a string that spells
        // a path. So the question is put to the parser rather than answered
        // from the spelling: a host here is one the parser created.
        //
        // `file:/data/` is why this cannot be decided by scheme. `file:` is a
        // WHATWG special scheme that does NOT fill, so it parses hostless and
        // is accepted — and it is the published minimal spelling of a file
        // root. A spelling that does not parse is accepted for the reason
        // below.
        return match Url::parse(raw) {
            Ok(parsed) => parsed.host_str().is_none(),
            Err(_) => true,
        };
    };
    // A spelling that does not parse has no parsed authority to compare
    // against, and answering `false` for it would put "this address moved" on a
    // string whose real problem is that it is not an address. Every caller
    // parses immediately afterwards and gets the parser's own diagnostic, which
    // is the better one — `s3://a b/x` should read as an invalid URL, not as a
    // retarget.
    let Ok(parsed) = Url::parse(raw) else {
        return true;
    };
    // Asked of the parsed URL's shape, not of what the parser did to it: a
    // share whose first segment is a drive letter is a local disk to a parser
    // that discards the host and a share to one that keeps it, and `url` has
    // shipped both. The raw comparison below only sees the discarding kind.
    if file_share_names_drive_letter(&parsed) {
        return false;
    }
    let parsed_host_exists = parsed.host_str().is_some();
    if authority.is_empty() {
        return !parsed_host_exists;
    }
    if parsed_host_exists {
        return true;
    }
    // Percent-decoded before comparing, because the parser decodes the host
    // before it decides: measured, `file://loc%61lhost/tmp/x` parses to
    // `file:///tmp/x` exactly as the plain spelling does, so a byte comparison
    // would refuse a spelling of localhost that names the same file.
    let decoded = percent_decode(authority.as_bytes()).collect::<Vec<u8>>();
    std::str::from_utf8(&decoded).is_ok_and(|decoded| decoded.eq_ignore_ascii_case("localhost"))
}

/// True when `Url::parse` leaves `raw` naming the node its spelling names.
///
/// [`canonicalize_preserves_node`] inspects an **already-parsed** `Url`, and by
/// then the parser has resolved dot segments, removed every ASCII TAB, LF and
/// CR, trimmed leading and trailing C0 controls and spaces, folded `\` to `/`
/// on a special scheme, and — for `file:` with a drive-letter first segment,
/// up to `url` 2.5.8 — discarded the host. Each of those moves the address to a different node,
/// and none of them is visible in the parsed form. For an address a
/// caller **sent** that is exactly right — the request is a question and
/// normalizing it is the point. For one a plugin or a server **returned** it is
/// a retarget the host cannot see: `s3://bucket/public/../private/secret`
/// arrives as `s3://bucket/private/secret`, passes as a fixed point, and is
/// handed to a caller as the address of an object it was never shown.
///
/// **Nothing that went through a `Url` on the far side can be refused here.**
/// A `Url`'s serialization has its dot segments already resolved, carries no
/// raw TAB, LF or CR and no untrimmed edge, and carries no `\` in the region
/// where a special scheme would fold one — measured,
/// `Url::parse("s3://b/a/../c").as_str()` is `"s3://b/c"`. So every spelling
/// this refuses was built by string formatting and was about to be silently
/// moved. There is no third case to trade against, and
/// `a_serialized_url_is_never_refused` pins it by round-tripping every refused
/// row.
///
/// **One exception, and it is deliberate:** a `file:` share whose first
/// segment is a Windows drive letter. `url` 2.5.9 keeps the host there, so
/// `file://server/C:/x` is its own serialization, but a parser following the
/// older URL Standard text (`url` 2.5.8 among them) reads the same string as
/// the local disk `C:`. It is refused on its shape whoever built it; a plugin
/// that means a directory named `C:` on the share spells it `C%3A`, which is
/// what [`canonicalize`] emits. `AMBIGUOUS_FILE_SHARES` pins both halves.
///
/// That region is the point of the qualification: the parser folds `\` in the
/// authority and path states only, so `https://h/a?x=a\b` and
/// `https://h/a#f\g` are their own serializations and must be accepted. A
/// backslash scan over the whole string refuses both.
///
/// A literal `..` segment is not the price: it is not expressible as an address
/// at all, because the URL Standard reads `%2e%2e` as a double-dot segment too.
/// The plugin obligation is unchanged — this refuses a spelling that cannot
/// mean what it says, rather than asking for a different one.
///
/// The empty-segment collapse is deliberately **not** here. The parser keeps a
/// doubled separator, so [`canonicalize_preserves_node`] already sees and
/// refuses it; duplicating it would be a second copy to keep in step.
#[must_use]
pub fn parsing_preserves_node(raw: &str) -> bool {
    if raw
        .bytes()
        .any(|byte| matches!(byte, b'\t' | b'\n' | b'\r'))
        || raw.starts_with(|c: char| c.is_ascii() && c as u8 <= b' ')
        || raw.ends_with(|c: char| c.is_ascii() && c as u8 <= b' ')
    {
        return false;
    }
    // Bounded to the region before the query, because that is where the fold
    // happens: the parser converts `\` in the authority and path states and
    // leaves it alone in the query and fragment. Measured — `Url::parse` keeps
    // `https://h/a?x=a\b` and `https://h/a#f\g` byte-identical, so scanning
    // the whole string would refuse a `Url`'s own serialization.
    let before_query = raw.split(['?', '#']).next().unwrap_or(raw);
    if let Some((scheme, _)) = raw.split_once(':')
        && scheme_folds_backslash(scheme)
        && before_query.contains('\\')
    {
        return false;
    }
    // The authority is parsed by a state machine that, up to `url` 2.5.8, did
    // not consult the scheme list above: a raw `\` terminated the port state
    // whatever the scheme, so the bytes after it left the authority for the
    // path. Measured on 2.5.8, `s3://corp:\secret/` parsed to
    // `s3://corp/\secret/` — the raw scan below stops at the trailing `/` and
    // sees a path of `/`, and the parsed form is a fixed point, so neither half
    // of the returned-address contract could see the move. `url` 2.5.9 ends the
    // port on `\` only for a scheme with a default port, so that spelling is
    // now `InvalidPort`; the clause stays so this answer does not depend on the
    // pinned parser release (`spellings_the_parser_now_refuses_stay_refused`).
    //
    // The scan is bounded to the authority because that is the region the
    // state machine reads; a `\` in the path is either folded (handled above,
    // by scheme) or an ordinary byte.
    //
    // **The load-bearing case is a NON-SPECIAL scheme.** On a special scheme the
    // parser folds `\` to `/` before the authority is delimited at all, so the
    // host itself moves — measured, `https://co\rp/x` parses with host `co` and
    // `https://us\er@h/x` with host `us`, the userinfo destroyed rather than
    // escaped — and the clause above already refuses every one of those. This
    // clause exists for the schemes that clause does not cover.
    //
    // Scoped to the HOST/PORT region, which the last raw `@` delimits — the
    // same boundary the parser uses. Before that `@` the byte is inside
    // userinfo, where a non-special scheme's parser does NOT terminate, so the
    // scan and the parser agree and there is nothing to refuse:
    // `s3://DOMAIN\alice@bucket/team/` parses to userinfo `DOMAIN%5Calice`,
    // host `bucket`, path `/team/`. The policy loader reached the same
    // narrowing from the parser's state table
    // (`authz-policy/src/rules.rs`, the `raw_authority` guard), and refusing
    // userinfo here would contradict a spelling it is tested to accept.
    //
    // It cannot refuse a `Url`'s own serialization, by two different
    // mechanisms. On a non-special scheme a raw `\` in the HOST does not parse
    // at all (`s3://co\rp/x` is `InvalidDomainCharacter`), and in the PORT it
    // does not parse either from `url` 2.5.9 (`InvalidPort`; 2.5.8 moved it to
    // the path), so neither serialization retains it there;
    // on a special scheme the fold means no serialization retains it either.
    // Both are asserted in `parsing_that_preserves_the_node_is_accepted`.
    if raw_authority(raw).is_some_and(|authority| {
        authority
            .rsplit_once('@')
            .map_or(authority, |(_userinfo, host_port)| host_port)
            .contains('\\')
    }) {
        return false;
    }
    // Check that the parser neither moves the authority nor rewrites a
    // reserved escape in the host.
    if !parsing_preserves_authority(raw)
        || raw
            .split_once(':')
            .is_some_and(|(scheme, _)| special_host_decodes_reserved_escape(raw, scheme))
    {
        return false;
    }
    match raw_path(raw) {
        // Percent-decode each segment before comparing: the URL Standard reads
        // `%2e` as a dot for dot-segment purposes, so `public/%2E%2E/private`
        // is resolved by the parser exactly as the raw spelling is.
        RawPath::Path(path) => !path.split('/').any(|segment| {
            let decoded = percent_decode(segment.as_bytes()).collect::<Vec<u8>>();
            decoded == b"." || decoded == b".."
        }),
        RawPath::Empty => true,
        // The path region cannot be located, so the question is answered a
        // different way: if the parser's own serialization is byte-identical
        // to the input, the parser rewrote nothing and there is nothing to
        // refuse. `s3:/a/b` round-trips exactly and is accepted (a boundary
        // that requires an authority refuses it on that ground, with a
        // diagnostic that says so); `file:/a/../b` serializes as `file:///b`
        // and is refused. A blanket refusal here reported a rewrite that had
        // not happened.
        RawPath::Unlocatable => Url::parse(raw).is_ok_and(|url| url.as_str() == raw),
    }
}

/// True when a raw `\` in `rest` — everything after `scheme:` — falls where the
/// parser decides an authority **that the raw scan would otherwise misread**,
/// on a scheme that folds `\` to `/`.
///
/// Two positions, and neither is visible to [`raw_authority`], which knows only
/// `//` and `/?#`:
///
/// - **The two leading separators.** The parser accepts `\` for either, so
///   `file:\\server\share\x` and `https:/\evil.example.com/x` introduce an
///   authority that a raw scan for `//` reports as absent.
/// - **The authority's terminator.** The authority ends at the first `/`, `\`,
///   `?` or `#`; when that byte is a `\` the raw scan runs past it and reads
///   the following bytes as part of the authority. Measured,
///   `file://server\C:/x` parses to `file:///C:/x` — the host destroyed — and
///   `https://user\name@h/x` parses with host `user`, the `@h` demoted to the
///   path.
///
/// A **single** leading separator is deliberately not one of them, and that is
/// not because it is harmless: `https:\evil.example.com/x` parses with host
/// `evil.example.com`, created out of what reads as a path. It is left here
/// because its forward-slash twin `https:/evil.example.com/x` does exactly the
/// same thing, so the `\` is not what decides it — the caller answers both from
/// the parsed host, in the arm [`parsing_preserves_authority`] reaches when
/// [`raw_authority`] finds no `//`. A rule about `\` that covered one and not
/// the other would leave the hole open under its plainer spelling.
///
/// Every other `\` is inside the path, where the fold changes the path and
/// leaves the authority alone: `file:///C:\data\` is one URL with
/// `file:///C:/data/`, and both have no host. Normalizing a configuration
/// address's path is what parsing it is for, so this must not answer for it.
/// The query and fragment need no exclusion — they cannot be reached before the
/// authority's terminator — and `https://h/a?x=a\b` is its own serialization.
fn backslash_decides_authority(rest: &str) -> bool {
    let mut leading = rest.chars();
    let (Some(first), Some(second)) = (leading.next(), leading.next()) else {
        return false;
    };
    let is_separator = |c: char| c == '/' || c == '\\';
    if !is_separator(first) || !is_separator(second) {
        // Fewer than two leading separators: whether the parser found an
        // authority there anyway is answered from the parsed host by the
        // caller, for both separator spellings at once.
        return false;
    }
    if first == '\\' || second == '\\' {
        return true;
    }
    let after_separators = &rest[first.len_utf8() + second.len_utf8()..];
    after_separators
        .find(['/', '\\', '?', '#'])
        .is_some_and(|at| after_separators.as_bytes()[at] == b'\\')
}

/// The authority region of a raw URL string, `None` when it does not spell one.
///
/// Shares [`raw_path`]'s rule that an authority runs from `scheme://` to the
/// first `/`, `?` or `#`.
fn raw_authority(raw: &str) -> Option<&str> {
    let (_, rest) = raw.split_once(':')?;
    let after_slashes = rest.strip_prefix("//")?;
    Some(match after_slashes.find(['/', '?', '#']) {
        Some(at) => &after_slashes[..at],
        None => after_slashes,
    })
}

/// What [`raw_path`] could make of a raw URL string.
enum RawPath<'a> {
    /// The path region, starting at its leading `/`.
    Path(&'a str),
    /// An authority and no path — there is nothing for a dot segment to be in.
    Empty,
    /// The path region cannot be located from the raw string.
    Unlocatable,
}

/// The path region of a raw URL string.
///
/// An authority runs to the first `/`, `?` or `#`, and a raw `/` cannot appear
/// inside one, so this locates the path unambiguously even with userinfo, an
/// IPv6 literal or an explicit port. Bounding the scan matters: `..` is an
/// ordinary value in a query (`https://h/a?from=../b`) and the parser leaves it
/// alone there.
///
/// A string that does not spell its authority as `scheme://` is reported as
/// [`RawPath::Unlocatable`] rather than guessed at, because deciding where the
/// authority ends there means re-deriving WHATWG's state machine inside a
/// security check — `https:/h/x` gives host `h`, `file:/a/../b` gives no host
/// at all. [`parsing_preserves_node`] answers that arm by byte identity
/// instead of by refusal: it is the one shape where "did the parser rewrite
/// this?" can be asked directly.
fn raw_path(raw: &str) -> RawPath<'_> {
    let Some((_, rest)) = raw.split_once(':') else {
        return RawPath::Unlocatable;
    };
    let Some(after_slashes) = rest.strip_prefix("//") else {
        return RawPath::Unlocatable;
    };
    match after_slashes.find(['/', '?', '#']) {
        Some(at) if after_slashes.as_bytes()[at] == b'/' => {
            let path = &after_slashes[at..];
            let end = path.find(['?', '#']).unwrap_or(path.len());
            RawPath::Path(&path[..end])
        }
        _ => RawPath::Empty,
    }
}

/// The WHATWG **special schemes**, the closed set for which the parser folds a
/// raw `\` to `/` in both the authority state and the path state. A scheme off
/// this list is parsed opaquely and a backslash stays an ordinary key byte, so
/// refusing it there would reject a well-formed `s3://b/data\ok` address.
///
/// Public because the authorization matcher's prefix loader draws the same
/// distinction for the same reason, and a closed set copied twice is two
/// things to keep in step.
#[must_use]
pub fn scheme_folds_backslash(scheme: &str) -> bool {
    ["ftp", "file", "http", "https", "ws", "wss"]
        .iter()
        .any(|special| scheme.eq_ignore_ascii_case(special))
}

/// The comparison form of an address: equal for two spellings that name the
/// same node.
///
/// `x` and `x/` name one node. Which of the two a caller wrote is a rendering
/// choice; whether the node is a file or a directory comes from `ObjectKind`.
/// Every site that asks "are these the same object?" — cache invalidation,
/// route dedup, alias ranking — compares this rather than the serialized
/// string, so the answer cannot depend on who spelled it.
///
/// The query is part of the key, because a version pin selects a different
/// node. Userinfo is not, because nothing in ovstorage consults it: two
/// bindings differing only in credentials are the same node.
///
/// This is a comparison form, not a canonical form. It is derived on demand
/// and never stored, so no address is rewritten and the trailing slash a
/// caller wrote survives everywhere it is rendered.
#[must_use]
pub fn node_key(url: &Url) -> (&str, Option<&str>, Option<u16>, &str, Option<&str>) {
    (
        url.scheme(),
        url.host_str(),
        url.port(),
        node_path(url),
        url.query(),
    )
}

/// The path with one trailing `/` removed, except at the root.
///
/// The `len() > 1` guard keeps the root `/` from becoming `""`, which would
/// make every root of an authority collide with every other. No guard on the
/// preceding segment is needed: [`canonicalize`] collapses runs of `/`, so a
/// canonical path has no empty segment for the strip to expose.
#[must_use]
pub fn node_path(url: &Url) -> &str {
    let path = url.path();
    if path.len() > 1 {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        // An empty path and `/` are the same root. `canonicalize` gives an
        // empty-authority path its `/`, but this is also reachable from a
        // caller that built a URL with `set_path` rather than parsing one, and
        // a root that compares unequal to itself routes nothing.
        "/"
    }
}

/// How many path segments a node's address pins, for ranking one scope against
/// another.
///
/// **Rank on this, never on the serialized byte length.** Byte length is
/// spelling-dependent: `…/root/` is one byte longer than `…/root`, and the two
/// name one node, so the more verbose spelling of one scope outranks the
/// plainer spelling of the same scope regardless of declaration order. Segment
/// count is a property of the node, so two spellings tie and a stable sort then
/// keeps the documented first-wins order.
///
/// A percent-escaped spelling is not a second example of this, for any `Url`
/// [`canonicalize`] produced: it decodes the path and re-encodes it with one
/// escape set, so `…/%70rivate/` is `…/private/` by then.
#[must_use]
pub fn node_segment_count(url: &Url) -> usize {
    node_path(url)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .count()
}

/// The specificity of a scope, for ordering one against another. More specific
/// sorts higher.
///
/// Depth first, then whether the scope pins a query. A pinned scope covers a
/// strict subset of its unpinned parent — same node path, one exact query — so
/// ranking on depth alone ties them and registration order decides, leaving the
/// pinned scope unreachable for precisely the address it publishes.
///
/// **How a tie resolves is the caller's choice, not this function's**, and the
/// two shapes in the tree differ: a `Reverse` stable sort keeps the
/// first-declared scope, while `max_by_key` returns the *last* maximum and so
/// keeps the last-declared one. Both are defensible — two scopes that tie on
/// specificity and both match an address must be nested, which is a
/// configuration the load-time checks reject — but do not read one of them off
/// this doc comment.
#[must_use]
pub fn node_rank(url: &Url) -> (usize, bool) {
    (node_segment_count(url), url.query().is_some())
}

/// The serialization a consumer should key on: the address with userinfo
/// removed and an absent authority spelled one way.
///
/// Userinfo is carried through an address and never consulted for identity —
/// not by the matcher, not by [`node_key`], not by routing. A consumer that
/// keys on the raw serialization therefore splits one node into as many rows as
/// there are credentials, and an invalidation written without a credential
/// reaches none of them: stale metadata served for an object that was just
/// deleted.
///
/// **An authority that is absent and one that is empty are the same node**, and
/// on a scheme the parser does not normalize they are two serializations:
/// measured, `broker:/x` and `broker:///x` both round-trip byte-identically and
/// [`node_key`] gives both `(scheme, None, None, "/x", None)`. A special scheme
/// hides the split — `file:/data/` parses as `file:///data/` — which is exactly
/// what makes it easy to miss on the schemes that ovstorage itself routes. Two
/// keys for one node is the same defect the userinfo strip exists to close, so
/// the empty-authority spelling is written for both.
///
/// The trailing slash is preserved, because this is a spelling rather than a
/// comparison form — see [`node_spellings`] for the pair a consumer holding
/// strings compares against.
#[must_use]
pub fn node_address(url: &Url) -> String {
    let mut bare = url.clone();
    if !url.username().is_empty() || url.password().is_some() {
        // Both setters return `Err(())` for a URL with no host, one whose host
        // is the empty domain, or one on the `file:` scheme. None is reachable
        // behind this guard, and it is worth stating because a swallowed error
        // here fails OPEN — the address would be returned with its credential
        // still in it, straight into a cache key. Measured: `s3://user@/x` and
        // `s3://user:pw@/x` are `EmptyHost`, and `file://user@server/x` does
        // not parse either, so no parsed URL carries userinfo without a host.
        let _ = bare.set_password(None);
        let _ = bare.set_username("");
    }
    if bare.host_str().is_none() {
        // `Err` for a cannot-be-a-base URL, which spells no authority at all,
        // and for `file:`, whose parser has already written the empty
        // authority. Both are collapsed already, so the failure is the no-op.
        let _ = bare.set_host(Some(""));
    }
    bare.into()
}

/// Return a comparison copy with only the canonical encoded path ASCII-lowercased.
///
/// The canonical escape set never escapes a letter, so folding this path is
/// equivalent to folding decoded ASCII letters. Percent-escape hex digits fold
/// too, harmlessly, because both sides of a comparison fold. Non-ASCII bytes
/// retain their meaning; Unicode case folding is deliberately not offered.
///
/// Scheme, host, query and all other components are untouched. A cannot-be-a-base
/// URL is returned unchanged. Use this for comparison keys, never to replace a
/// caller's address or its resource identity.
#[must_use]
pub fn case_fold_path(url: &Url) -> Url {
    let mut folded = url.clone();
    if !url.cannot_be_a_base() {
        folded.set_path(&url.path().to_ascii_lowercase());
    }
    folded
}

/// The two serialized spellings of one node: without a trailing `/`, then with
/// one. Equal at the root, where there is only one spelling.
///
/// For a consumer that holds addresses as strings rather than as parsed URLs —
/// the metadata cache keys on the serialization — so it can recognize both
/// spellings without re-deriving [`node_key`]'s rule at a third site or parsing
/// every row it scans.
#[must_use]
pub fn node_spellings(url: &Url) -> (String, String) {
    let path = node_path(url).to_string();
    // Userinfo is not part of identity, so neither spelling carries it — the
    // consumer keys on [`node_address`] for the same reason.
    let mut bare = Url::parse(&node_address(url)).unwrap_or_else(|_| url.clone());
    bare.set_path(&path);
    if path == "/" {
        // The root has one spelling. Appending would give `s3://b//`, an empty
        // segment that `canonicalize` collapses, so it could never match a
        // stored key — a second spelling that matches nothing is a claim this
        // function does not get to make.
        let bare: String = bare.into();
        return (bare.clone(), bare);
    }
    let mut slashed = bare.clone();
    slashed.set_path(&format!("{path}/"));
    (bare.into(), slashed.into())
}

/// Normalize a path that was rewritten into native separators, the way an
/// operating system reads it: collapse runs of `/`, **then** resolve dot
/// segments.
///
/// This is not the address pipeline. [`canonicalize`] resolves an address the
/// way a browser does (`normalize_url_path`), and its output carries no dot
/// segment and no separator run, so a backend opens exactly the node it names.
/// This function is for the one consumer that manufactures separators after
/// canonicalization: the authorization matcher on Windows, which reads a
/// canonical `%5C` as `\` and folds it to `/` because the filesystem will.
/// `private\\..\public` reaches `public` on Windows — `GetFullPathName`
/// collapses the run before it spends the `..` — so the matcher must collapse
/// first too, or it would judge the address as staying inside `private/`.
#[must_use]
pub fn normalize_decoded_path(decoded: &[u8]) -> Vec<u8> {
    let mut out = decoded.to_vec();
    collapse_empty_segments(&mut out);
    remove_dot_segments(&out)
}

/// The address path pipeline: resolve dot segments as a browser does (RFC 3986
/// §5.2.4, where an empty segment is a segment a `..` can spend itself on),
/// **then** collapse runs of `/`. Returns the path and whether a `..` tried to
/// climb above the root ([`remove_dot_segments_checked`]).
///
/// The input is a path whose `%2F` escapes are already separators: fully
/// decoded bytes, or on a scheme that keeps reserved escapes the output of
/// [`encode_path_tokens`], which decodes `%2F` and unreserved escapes and no
/// other escape of a `/` or a `.`. Either way the separator and dot structure
/// is the one the decoded path has, so every caller that asks where an address
/// goes gets one answer.
///
/// Shared by [`canonicalize`], [`canonicalize_preserves_node`] and the fallible
/// entry points, so they cannot disagree about what moves an address. Every
/// step that rewrites the path belongs here rather than in [`canonicalize`]'s
/// body: a step the validator does not know about is one that silently
/// retargets a returned address instead of refusing it.
fn normalize_url_path(path: &[u8], drive_is_root: bool) -> (Vec<u8>, bool) {
    let (mut out, escapes_root) = remove_dot_segments_checked(path, drive_is_root);
    collapse_empty_segments(&mut out);
    (out, escapes_root)
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Decode RFC 3986 §2.3 unreserved octets before syntax-based normalization.
/// Reserved escapes such as `%2F` and `%25` remain opaque.
///
/// A `%` that does not start an escape is written `%25`, so the output decodes
/// to what the input decodes to once: a stray `%` cannot join a decoded byte
/// into a new escape (`%2%46` stays the three bytes `%2F`, never a separator,
/// and `%4%31` stays `%41`, never `A`). Reference resolution hands this output
/// to a parser that decodes it again.
fn decode_unreserved(encoded: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded.len());
    let mut i = 0;
    while i < encoded.len() {
        if encoded[i] == b'%'
            && i + 2 < encoded.len()
            && encoded[i + 1].is_ascii_hexdigit()
            && encoded[i + 2].is_ascii_hexdigit()
        {
            let decoded = percent_decode(&encoded[i..i + 3]).next().unwrap();
            if is_unreserved(decoded) {
                out.push(decoded);
            } else {
                out.extend_from_slice(&encoded[i..i + 3]);
            }
            i += 3;
            continue;
        }
        if encoded[i] == b'%' {
            out.extend_from_slice(b"%25");
        } else {
            out.push(encoded[i]);
        }
        i += 1;
    }
    out
}

/// RFC 3986 §6.2.2 percent-encoding normalization. Only unreserved octets
/// become literal characters; reserved escapes keep their meaning and use
/// uppercase hex. Host letters additionally fold to lowercase, without
/// lowercasing the hex digits of escapes that remain opaque.
fn normalize_component(encoded: &str, lowercase: bool) -> String {
    let bytes = encoded.as_bytes();
    // Reserve for every '%' becoming "%25" before copying credential bytes.
    let percents = bytes.iter().filter(|&&byte| byte == b'%').count();
    let capacity = percents
        .checked_mul(2)
        .and_then(|extra| bytes.len().checked_add(extra))
        .expect("normalized component capacity overflow");
    let mut out = Vec::with_capacity(capacity);
    #[cfg(test)]
    let initial_capacity = out.capacity();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let decoded = percent_decode(&bytes[i..i + 3]).next().unwrap();
                if is_unreserved(decoded) {
                    out.push(if lowercase {
                        decoded.to_ascii_lowercase()
                    } else {
                        decoded
                    });
                } else {
                    out.extend_from_slice(&[
                        b'%',
                        bytes[i + 1].to_ascii_uppercase(),
                        bytes[i + 2].to_ascii_uppercase(),
                    ]);
                }
                i += 3;
                continue;
            }
            // The fallible boundaries refuse malformed component escapes.
            // The infallible projection still escapes a literal '%' so it
            // cannot manufacture an escape that a second pass decodes.
            out.extend_from_slice(b"%25");
        } else {
            out.push(if lowercase {
                bytes[i].to_ascii_lowercase()
            } else {
                bytes[i]
            });
        }
        i += 1;
    }
    #[cfg(test)]
    assert_eq!(
        out.capacity(),
        initial_capacity,
        "normalization reallocated"
    );
    String::from_utf8(out).expect("normalization only changes ASCII bytes")
}

/// Normalize query escapes without changing any other URL component.
#[doc(hidden)]
#[must_use]
pub fn normalize_query(encoded: &str) -> String {
    normalize_component(encoded, false)
}

fn has_valid_escapes(encoded: &str) -> bool {
    let mut bytes = encoded.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%'
            && !(bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                && bytes.next().is_some_and(|b| b.is_ascii_hexdigit()))
        {
            return false;
        }
    }
    true
}

fn components_have_valid_escapes(url: &Url) -> bool {
    [
        url.host_str(),
        Some(url.username()),
        url.password(),
        url.query(),
    ]
    .into_iter()
    .flatten()
    .all(has_valid_escapes)
}

/// Why [`resolve_canonical_path_bytes`] refused a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathRefusal {
    /// A `..` climbs above the root of the path.
    EscapesRoot,
    /// An authority-less path would gain an authority once its dot segments
    /// are removed and the URL is recomposed.
    IntroducesAuthority,
}

impl PathRefusal {
    fn error(self) -> crate::Error {
        crate::Error::new(
            crate::ErrorCode::InvalidArgument,
            match self {
                Self::EscapesRoot => "address path climbs above its root with a '..' segment",
                Self::IntroducesAuthority => {
                    "address path would gain an authority once its dot segments are removed"
                }
            },
        )
    }
}

/// Normalize an encoded URL path into its decoded canonical byte sequence.
///
/// The rule is a browser's, with one addition: percent-decode the path (so
/// `%2F` is a separator and `%2e` is a dot), resolve dot segments per RFC 3986
/// §5.2.4 (an empty segment is a segment, so `a//../b` names `a/b`), then
/// collapse runs of `/` (`a//b` names `a/b`). `a%2F..%2Fb` names `b`.
///
/// The one harm a dot segment can do is climb above the root, so that is the
/// one thing refused ([`PathRefusal::EscapesRoot`]): `a/../../x` and
/// `a%2F..%2F..%2Fx` alike, and on a local `file:` path a `..` above a leading
/// drive letter (`file:///C:/../x`, see [`drive_is_root`]). The infallible
/// [`canonicalize`] discards such a `..` as §5.2.4 does; every entry point that
/// can refuse uses this.
///
/// An authority-less path is refused too ([`PathRefusal::IntroducesAuthority`])
/// when a URL parser's reading of it, with `%2F` opaque, leaves a leading `//`
/// once its dot segments are removed (`broker:/.//evil`): an RFC 3986 reader
/// recomposes that `//` as an authority the address never had. The rule's own
/// reading cannot do that, because it collapses separator runs, so
/// `broker:/%2Fassets` names `broker:/assets`.
fn resolve_canonical_path_bytes(
    encoded_path: &[u8],
    has_authority: bool,
    scheme: &str,
    drive_is_root: bool,
) -> Result<Vec<u8>, PathRefusal> {
    let decoded = percent_decode(encoded_path).collect::<Vec<u8>>();
    let (resolved, escapes_root) = normalize_url_path(&decoded, drive_is_root);
    if escapes_root {
        return Err(PathRefusal::EscapesRoot);
    }
    if !has_authority && parser_reading_introduces_authority(encoded_path, scheme) {
        return Err(PathRefusal::IntroducesAuthority);
    }
    Ok(resolved)
}

/// Whether an authority-less `path`, read the way a URL parser reads it (`%2F`
/// opaque, with or without unreserved escapes decoded), starts with `//` once
/// its dot segments are removed, so that recomposing it would start an
/// authority. A local file's empty authority (`//` followed by `/` or nothing)
/// is equivalent to none.
fn parser_reading_introduces_authority(path: &[u8], scheme: &str) -> bool {
    let introduces = |path: &[u8]| {
        path.strip_prefix(b"//").is_some_and(|authority| {
            !scheme.eq_ignore_ascii_case("file") || (!authority.is_empty() && authority[0] != b'/')
        })
    };
    introduces(&remove_dot_segments(path))
        || introduces(&remove_dot_segments(&decode_unreserved(path)))
}

/// Whether a leading drive letter is the root of a `file:` path: only on a
/// local path (no host, or an empty one). Under a named host the first segment
/// is a share directory; one spelled `C%3A` is an ordinary directory named
/// `C:` that a `..` may leave (`file://srv/C%3A/..` names `file://srv/`).
fn drive_is_root(scheme: &str, host: Option<&str>) -> bool {
    scheme.eq_ignore_ascii_case("file") && host.is_none_or(str::is_empty)
}

/// [`drive_is_root`] for a parsed [`Url`].
fn url_drive_is_root(url: &Url) -> bool {
    drive_is_root(url.scheme(), url.host_str())
}

/// A file share must retain its host after RFC unreserved decoding and dot removal.
///
/// That includes not naming a drive letter at all: a share whose normalized
/// first segment is `C:` or `C|` is a local disk to any parser that discards
/// the host, so it is refused here on its shape, whatever this parser made of
/// it (see [`file_share_names_drive_letter`]).
fn file_normalization_preserves_authority(url: &Url) -> bool {
    if url.scheme() != "file" || url.host_str().is_none() {
        return true;
    }
    if file_share_names_drive_letter(url) {
        return false;
    }
    let normalized = remove_dot_segments(&decode_unreserved(url.path().as_bytes()));
    let path = std::str::from_utf8(&normalized).expect("URL paths are ASCII-encoded");
    parsing_preserves_authority(&format!("file://{}{path}", url.authority()))
}

/// True when `url` is a `file:` URL with a non-empty host whose first path
/// segment, read the way RFC 3986 normalization reads it, is a Windows drive
/// letter: an ASCII letter followed by `:` or `|`.
///
/// Such an address has no single meaning. A parser following the older URL
/// Standard text, including `url` 2.5.8, discards the host and reads a local
/// disk; `url` 2.5.9 keeps the host and reads a share. Addresses cross string
/// boundaries on every hop, so refusing the shape is the only answer that does
/// not depend on which parser is on the far side of the next one.
///
/// The segment is read after decoding unreserved escapes and `%2F` and
/// removing dot segments, as every address path is, which is what makes `%43:`
/// and `%43|` (`%43` is `C`), `x/../C:` and `C:%2Fx` the same shape as `C:`.
/// Any other reserved escape stays opaque, so
/// `C%3A` and `C%7C` are directories named `C:` and `C|` on the share, and
/// that escaped spelling is the canonical form [`canonicalize`] emits for a
/// share. `localhost` never reaches this: every parser drops that host, so
/// `file://localhost/C:/x` is the local disk `C:` to every reader.
///
/// The rule is the parser's own drive-letter test (a whole segment of exactly
/// two bytes), so `C:x` and `CC:` are ordinary names that no reader moves.
///
/// Public for a configuration boundary that wants to say *why* it refused:
/// [`parsing_preserves_authority`] already answers `false` for every such
/// address, but "resolves to a different authority" is not true of one this
/// parser leaves where it is.
#[must_use]
pub fn file_share_names_drive_letter(url: &Url) -> bool {
    if url.scheme() != "file" || !matches!(url.host_str(), Some(host) if !host.is_empty()) {
        return false;
    }
    share_path_names_drive_letter(url.path())
}

/// [`file_share_names_drive_letter`] asked of a share path as written: `%2F` is
/// a separator, unreserved escapes decode and separator runs collapse, so
/// `C:%2Fx`, `%43:/x`, `x%2F..%2FC:/x` and `./%2F/C:` all name the drive.
/// `C%3A` stays a directory named `C:`.
fn share_path_names_drive_letter(path: &str) -> bool {
    let (normalized, _) = normalize_url_path(
        &decode_unreserved(decode_path_separators(path).as_bytes()),
        false,
    );
    let first_segment = normalized
        .strip_prefix(b"/")
        .unwrap_or(&normalized)
        .split(|byte| *byte == b'/')
        .next()
        .unwrap_or_default();
    matches!(first_segment, [letter, b':' | b'|'] if letter.is_ascii_alphabetic())
}

/// Apply the `url` crate's pre-parse input cleanup: trim leading and trailing
/// ASCII C0 controls and spaces, strip ASCII TAB/LF/CR, and fold `\` to `/`
/// before any query or fragment when `scheme` is a WHATWG special scheme.
#[doc(hidden)]
#[must_use]
pub fn clean_url_parser_input(raw: &str, scheme: &str) -> String {
    let mut cleaned = clean_url_parser_whitespace(raw).into_owned();
    if scheme_folds_backslash(scheme) {
        let path_end = cleaned.find(['?', '#']).unwrap_or(cleaned.len());
        if cleaned[..path_end].contains('\\') {
            let folded = cleaned[..path_end].replace('\\', "/");
            cleaned.replace_range(..path_end, &folded);
        }
    }
    cleaned
}

/// Remove only the bytes the URL parser deletes, preserving the separators
/// needed to check authority before WHATWG backslash folding.
fn clean_url_parser_whitespace(raw: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = raw.trim_matches(|c: char| c.is_ascii() && (c as u8) <= b' ');
    if trimmed.contains(['\t', '\n', '\r']) {
        std::borrow::Cow::Owned(
            trimmed
                .chars()
                .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
                .collect(),
        )
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    }
}

/// Special-scheme hosts are percent-decoded before domain parsing. Do not
/// let that step replace an encoded reserved octet with its literal form
/// (RFC 3986 §2.2). Inspect only the raw host, not userinfo or the path.
fn special_host_decodes_reserved_escape(raw: &str, scheme: &str) -> bool {
    if !scheme_folds_backslash(scheme) {
        return false;
    }
    let Some(authority) = raw_authority(raw) else {
        return false;
    };
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port);
    host_port.as_bytes().windows(3).any(|escape| {
        escape[0] == b'%'
            && escape[1].is_ascii_hexdigit()
            && escape[2].is_ascii_hexdigit()
            && percent_decode(escape)
                .next()
                .is_some_and(|byte| b":/?#[]@!$&'()*+,;=".contains(&byte))
    })
}

/// Check the raw URL string and return the path the address names, read from
/// the raw spelling, when the raw string locates its path.
///
/// Refused: a raw path that climbs above its root or gains an authority
/// ([`resolve_canonical_path_bytes`]), a share path that names a drive letter
/// ([`share_path_names_drive_letter`]), parsing that moves an authority or
/// decodes a reserved escape in its host, and, where the raw string cannot
/// locate its path, a parser reading that differs from the raw one.
///
/// `Url::parse` resolves unescaped dot segments and discards a `..` above the
/// root (`s3://b/../x` → `s3://b/x`), and pins Windows drive roots
/// (`file:///C:/../asset` → `file:///C:/asset`), so by the time
/// [`try_canonicalize`] inspects the parsed `Url` the raw path's dot segments
/// have already been consumed. String entry boundaries (`address::parse`,
/// plugin ABI URL marshaling, and CLI argument resolution) check the raw input
/// with [`try_canonicalize_parsed`] so both of those climbs are refused.
fn raw_address_refusal(raw: &str, parsed: &Url) -> crate::Result<Option<String>> {
    let contradicts = || {
        Err(crate::Error::new(
            crate::ErrorCode::InvalidArgument,
            "address parsing or canonicalization contradicts RFC 3986 path or authority \
             normalization",
        ))
    };
    if parsed.cannot_be_a_base() {
        return Ok(None);
    }
    let unfolded = clean_url_parser_whitespace(raw);
    let cleaned = clean_url_parser_input(&unfolded, parsed.scheme());
    if !parsing_preserves_authority(&unfolded)
        || (cleaned != unfolded && !parsing_preserves_authority(&cleaned))
        || special_host_decodes_reserved_escape(&cleaned, parsed.scheme())
    {
        return contradicts();
    }
    let Some((_, rest)) = cleaned.split_once(':') else {
        return Ok(None);
    };
    let after_scheme = rest.split(['?', '#']).next().unwrap_or(rest);
    let raw_has_authority = after_scheme.starts_with("//");
    let path_input = format!("{}:{after_scheme}", parsed.scheme());
    let mut raw_path_cow: std::borrow::Cow<'_, str> = if parsed.scheme() == "file" {
        if let Some(after_two) = after_scheme.strip_prefix("//") {
            std::borrow::Cow::Borrowed(after_two.find('/').map_or("/", |i| &after_two[i..]))
        } else {
            std::borrow::Cow::Borrowed(after_scheme)
        }
    } else {
        match raw_path(&path_input) {
            RawPath::Path(path) => std::borrow::Cow::Borrowed(path),
            RawPath::Empty => std::borrow::Cow::Borrowed("/"),
            RawPath::Unlocatable => std::borrow::Cow::Borrowed(after_scheme),
        }
    };
    if parsed.scheme() == "file" {
        let raw_first = raw_path_cow
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap_or("");
        let parsed_first = parsed
            .path()
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap_or("");
        if raw_first.len() == 2
            && raw_first.as_bytes()[0].is_ascii_alphabetic()
            && raw_first.as_bytes()[1] == b'|'
            && parsed_first.as_bytes() == [raw_first.as_bytes()[0], b':']
        {
            // Match only the pipe-drive rewrite the parser actually performed.
            let at = raw_path_cow.find('|').expect("pipe in first drive segment");
            raw_path_cow.to_mut().replace_range(at..=at, ":");
        } else if !raw_has_authority {
            for candidate in [
                remove_dot_segments(raw_path_cow.as_bytes()),
                remove_dot_segments(&decode_unreserved(&remove_dot_segments(
                    raw_path_cow.as_bytes(),
                ))),
                remove_dot_segments(&decode_unreserved(raw_path_cow.as_bytes())),
                // The rule's own reading, separator runs collapsed, so a
                // drive that only collapse brings to the front
                // (`file:/.///C|`) is asked about too.
                normalize_url_path(
                    &decode_unreserved(decode_path_separators(&raw_path_cow).as_bytes()),
                    false,
                )
                .0,
            ] {
                let first_seg = candidate
                    .strip_prefix(b"/")
                    .unwrap_or(&candidate)
                    .split(|&b| b == b'/')
                    .next()
                    .unwrap_or(b"");
                if first_seg.len() == 2
                    && first_seg[0].is_ascii_alphabetic()
                    && first_seg[1] == b'|'
                {
                    return contradicts();
                }
            }
        }
    }
    let drive_root = drive_is_root(parsed.scheme(), parsed.host_str());
    let mut raw_resolved = match resolve_canonical_path_bytes(
        raw_path_cow.as_bytes(),
        raw_has_authority,
        parsed.scheme(),
        drive_root,
    ) {
        Ok(resolved) => resolved,
        Err(refusal) => return Err(refusal.error()),
    };
    // The raw string locates its own path when it spells an authority as
    // `//`, or when the parser cannot promote a path segment to a host: a
    // scheme that is not special, or `file:`. Then the path is read from the
    // raw spelling alone, so the parser's own dot-segment pass (which spends a
    // literal `..` on a whole segment before a `%2F` in it can separate, and
    // keeps no record of which spelling of a reserved character it popped)
    // never decides where an address goes.
    let raw_locates_path =
        raw_has_authority || parsed.scheme() == "file" || !scheme_folds_backslash(parsed.scheme());
    if raw_locates_path {
        if parsed.scheme() == "file"
            && parsed.host_str().is_some_and(|host| !host.is_empty())
            && share_path_names_drive_letter(&raw_path_cow)
        {
            return Err(drive_letter_under_host(parsed));
        }
        let mut raw_path = raw_path_cow.into_owned();
        if parsed.scheme() == "file" && !raw_path.starts_with('/') {
            raw_path.insert(0, '/');
        }
        return Ok(Some(raw_path));
    }
    // A special scheme without `//` (`https:/h/x`): the parser promotes the
    // first segment to a host, so the raw path cannot be located and the
    // parser's reading must agree with the raw one.
    if parsed.scheme() == "file" && !raw_resolved.starts_with(b"/") {
        raw_resolved.insert(0, b'/');
    }
    let parsed_path = if parsed.has_authority() && parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let parsed_resolved = match resolve_canonical_path_bytes(
        parsed_path.as_bytes(),
        parsed.has_authority(),
        parsed.scheme(),
        drive_root,
    ) {
        Ok(resolved) => resolved,
        Err(refusal) => return Err(refusal.error()),
    };
    let canonical = canonicalize(parsed.clone());
    let returned_decoded = percent_decode(canonical.path().as_bytes()).collect::<Vec<u8>>();
    if raw_resolved != parsed_resolved || raw_resolved != returned_decoded {
        return contradicts();
    }
    Ok(None)
}

/// The refusal for a share whose first segment is a drive letter, shared by
/// both fallible entry points so the two say the same thing.
///
/// It names both readings because the right rewrite depends on which one the
/// caller meant, and the address cannot say. A `file:` URL carries no
/// userinfo, so the host is safe to render.
fn drive_letter_under_host(url: &Url) -> crate::Error {
    crate::Error::new(
        crate::ErrorCode::InvalidArgument,
        format!(
            "file URL names a Windows drive letter as the first path segment under host `{}`; \
             URL parsers disagree about whether that is the share or the local disk. Write a \
             local drive with no host (`file:///C:/...`), or escape the second character for a \
             directory on the share: `C%3A` for one named `C:`, `C%7C` for one named `C|`",
            url.host_str().unwrap_or_default()
        ),
    )
}

/// Canonicalize an address [`Url`], refusing an address whose path climbs
/// above its root.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::InvalidArgument`] for an opaque URL,
/// malformed percent-escapes in the host, userinfo or query,
/// a file share whose host would be lost under RFC normalization,
/// or a path whose dot segments, once `%2F` is decoded to a separator, climb
/// above its root (for example `a%2F..%2F..%2Fb`). Callers that also hold the
/// unparsed string should call [`try_canonicalize_parsed`] so climbs that
/// `Url::parse` discards during parsing (`s3://b/../x`, `file:///C:/../asset`)
/// are refused as well.
pub fn try_canonicalize(url: Url) -> crate::Result<Url> {
    if url.cannot_be_a_base() {
        return Err(crate::Error::new(
            crate::ErrorCode::InvalidArgument,
            "opaque URLs are not ovstorage addresses",
        ));
    }
    if !components_have_valid_escapes(&url) {
        return Err(crate::Error::new(
            crate::ErrorCode::InvalidArgument,
            "address host, userinfo, or query contains an invalid percent escape",
        ));
    }
    if file_share_names_drive_letter(&url) {
        return Err(drive_letter_under_host(&url));
    }
    if !file_normalization_preserves_authority(&url) {
        return Err(crate::Error::new(
            crate::ErrorCode::InvalidArgument,
            "file URL loses its host under RFC 3986 normalization",
        ));
    }
    if let Err(refusal) = resolve_canonical_path_bytes(
        url.path().as_bytes(),
        url.has_authority(),
        url.scheme(),
        url_drive_is_root(&url),
    ) {
        return Err(refusal.error());
    }
    Ok(canonicalize(url))
}

/// Parse an address string into its canonical [`Url`], reading the path from
/// the spelling as written.
///
/// This is the string entry of the Rust surfaces: the `ovstorage-plugin`
/// `address::parse` function and the string methods of
/// [`Stack`](crate::Stack) call it, and the plugin ABI applies the same rule
/// to the address strings a C host hands it, so one string names one address
/// whichever of them receives it.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::InvalidArgument`] when the string is not a
/// valid URL or is opaque (`s3:a/b`), and for every refusal
/// [`try_canonicalize_parsed`] makes.
pub fn parse_address(raw: &str) -> crate::Result<Url> {
    let url = Url::parse(raw).map_err(|error| {
        crate::Error::new(
            crate::ErrorCode::InvalidArgument,
            format!("invalid URL: {error}"),
        )
    })?;
    if url.cannot_be_a_base() {
        return Err(crate::Error::new(
            crate::ErrorCode::InvalidArgument,
            // The opaque payload is NOT interpolated. For a cannot-be-a-base
            // URL everything after the scheme is one opaque string, userinfo
            // included, and `Error`'s redactor cannot normalize it — it only
            // recognizes URL-shaped tokens. A policy loader forwards this
            // message, so `s3:reader:hunter2@h/x` would print the credential
            // into a startup error and the log. The scheme is the part that
            // helps and the part that is safe.
            format!(
                "address must have an authority; scheme '{}' was parsed as \
                 authority-less",
                url.scheme()
            ),
        ));
    }
    try_canonicalize_parsed(raw, url)
}

/// Canonicalize a [`Url`] alongside the raw string it was parsed from, reading
/// the path from the raw spelling.
///
/// `Url::parse` resolves literal dot segments itself, before a `%2F` can
/// separate (`s3://b/a/b%2Fc/../d` parses to `s3://b/a/d`), and discards a `..`
/// above the root. Wherever the raw string locates its path (it spells an
/// authority as `//`, or its scheme is not one the parser promotes a host
/// for), the rule is applied to the raw path and the result replaces the
/// parser's, so `s3://b/a/b%2Fc/../d` names `s3://b/a/b/d`. The typed checks of
/// [`try_canonicalize`] then run on that result.
///
/// # Errors
///
/// Returns [`crate::ErrorCode::InvalidArgument`] when the raw path climbs above
/// its root (`s3://b/a/../../x`, `s3://b/a%2F..%2F..%2Fx`, `file:///C:/../x`),
/// when a URL parser's reading of an authority-less path would gain a host
/// (`file:/work/..//srv/x`), when a file share names a drive letter in either
/// reading (`file://srv/C:%2Fx/../y`), when parsing moves an authority, or,
/// where the raw string cannot locate its path (`https:/h/x`), when the
/// parser's reading differs from the raw one. Opaque URLs and malformed
/// percent-escapes in the host, userinfo or query are also refused, as are
/// reserved host escapes decoded by special-scheme parsing. The URL parser's
/// whitespace cleanup applies before the raw authority and path checks.
pub fn try_canonicalize_parsed(raw: &str, mut url: Url) -> crate::Result<Url> {
    // Answered first so the diagnostic names the drive letter: the generic
    // authority check in `raw_address_refusal` refuses many of the same
    // addresses, but says nothing a caller can act on. The raw path is asked
    // the same question there.
    if file_share_names_drive_letter(&url) {
        return Err(drive_letter_under_host(&url));
    }
    // The raw path, already checked, replaces the parser's before the typed
    // checks run, so they see the node the address names. Its canonical
    // spelling has no dot segment for `set_path` to resolve.
    if let Some(raw_path) = raw_address_refusal(raw, &url)? {
        let path = canonical_path(&url, raw_path.as_bytes());
        url.set_path(&path);
    }
    try_canonicalize(url)
}

/// Canonicalize an address `Url` for the layer chain.
///
/// This applies RFC 3986 syntax normalization plus ovstorage's path
/// equivalences to an already-parsed URL:
///
/// 1. **Host.** Unreserved escapes are decoded (§6.2.2.2), host letters are
///    lowercased, and hex digits in remaining escapes are uppercased (§6.2.2.1).
///    Special-scheme hosts (such as `https:`) undergo WHATWG domain parsing
///    first; raw entry refuses reserved host escapes that parser would decode.
///    Path letters keep their case — the path is case-sensitive.
/// 2. **Empty-authority path.** An authority-bearing URL with an empty path
///    (e.g. `omniverse://host`) gains a `/` path (`omniverse://host/`) so
///    route-prefix matching is consistent regardless of whether the caller typed
///    the trailing slash. (The crate does this for special schemes, not ours.)
/// 3. **Path.** Percent-escapes are decoded to bytes (`%2F` becomes a
///    separator), dot segments are resolved as a browser does (RFC 3986
///    §5.2.4, so `a//../b` names `a/b` and `a%2F..%2Fb` names `b`), runs of
///    `/` are collapsed, and the result is re-encoded with the canonical set.
///    On a scheme whose escapes are significant ([`keeps_reserved_escapes`]:
///    `http`, `https`) only unreserved escapes and `%2F` decode; every other
///    escape stays an escape with uppercase hex, so `%2B` and `+` stay two
///    objects. A `..` above the root is discarded here; the fallible entry
///    points ([`try_canonicalize_parsed`] for raw strings, [`try_canonicalize`]
///    at typed `Stack` entry) refuse it instead. The trailing slash is **not**
///    touched: `docs` and `docs/` are two objects on a flat store, so
///    collapsing them would destroy real information.
/// 4. **Fragment.** Discarded. RFC 3986 §3.5 defines it as client-side and never
///    sent to a server, so two addresses differing only in fragment name one
///    node. Stripping rather than ignoring means no site downstream needs a
///    fragment rule of its own.
///
/// Userinfo and query use the same RFC unreserved-escape decoding and hex-case
/// normalization, preserving letter case, query parameter order, reserved
/// delimiters and literal `+`. No form-encoding conversion is applied:
/// `%41lice` becomes `Alice`, but `%2F` stays escaped and `+` stays `+`.
/// Fallible entry points refuse malformed escapes in these components and the
/// host. This infallible projection escapes a literal `%` there as `%25` to
/// prevent a second decode.
///
/// Idempotent: canonicalizing an already-canonical `Url` returns it unchanged.
///
/// **Total.** Every transformation is performed here rather than left to
/// [`Url::set_path`], and the encode sets above remove the triggers for the
/// three rewrites the crate would otherwise apply — so the setter has nothing
/// left to do and the function has nothing to refuse. The one rewrite that is
/// *allowed* to happen is the `file:` leading-slash collapse
/// (`file:///%2Fetc/passwd` names `//etc/passwd`, which the crate trims to
/// `/etc/passwd`); POSIX makes those the same file, and the raw spelling
/// `file:////etc/passwd` already collapses at parse today, so accepting it
/// keeps the two spellings in agreement.
///
/// A `cannot_be_a_base` address (`s3:a/b`) is returned untouched: the path
/// state machine never runs for that class, so normalizing it would
/// *half*-normalize it — a separator manufactured and the traversal left
/// unresolved. `address::parse` refuses that class outright instead.
///
/// What this gives up, stated plainly: correctness now rests on the encode
/// sets being complete rather than on a checked postcondition, so a future
/// `url` release inventing a rewrite we have not enumerated would be applied
/// silently. `canonical_form_survives_a_string_round_trip` is the guard —
/// it asserts the property over a corpus, so the failure surfaces in CI at
/// dependency-bump time rather than in a caller's process. Pin the `url` minor
/// version and treat a bump as a deliberate act.
pub fn canonicalize(mut url: Url) -> Url {
    // No hierarchical path to normalize, and `set_path` would manufacture a
    // separator here rather than resolve one. `address::parse` rejects it.
    if url.cannot_be_a_base() {
        return url;
    }

    // Normalize host escapes and letter case, retaining uppercase hex for
    // reserved escapes. Special-scheme hosts are already normalized on parse.
    let normalized_host = url.host_str().and_then(|host| {
        let normalized = normalize_component(host, true);
        (normalized != host).then_some(normalized)
    });
    if let Some(host) = normalized_host {
        // `set_host` only errors for schemes that forbid a host; we reach here
        // only when the URL already has one, so this just rewrites it lowercased.
        // Keep the original spelling on the impossible error rather than panic.
        let _ = url.set_host(Some(&host));
    }

    // RFC 3986 §6.2.2.2 applies to userinfo and query too. Preserve their
    // letter case, parameter order, reserved delimiters, and literal '+'.
    let username = normalize_component(url.username(), false);
    if username != url.username() {
        let _ = url.set_username(&username);
    }
    if let Some(password) = url.password() {
        let normalized = normalize_component(password, false);
        if normalized != password {
            let _ = url.set_password(Some(&normalized));
        }
    }
    if let Some(query) = url.query() {
        let normalized = normalize_query(query);
        if normalized != query {
            url.set_query(Some(&normalized));
        }
    }
    url.set_fragment(None);

    if url.has_authority() && url.path().is_empty() {
        url.set_path("/");
    }

    // `Url::path` returns the *encoded* path, so this decode is not redundant.
    // Working in bytes throughout is what keeps `x%FF` and `x%FE` distinct: no
    // `String` is ever built from the payload, so the question of whether the
    // bytes are valid UTF-8 never arises.
    let encoded = canonical_path(&url, url.path().as_bytes());
    url.set_path(&encoded);
    url
}

/// The canonical spelling of `path` (a serialized URL path) for `url`'s scheme
/// and host: decoded, dot segments removed and separator runs collapsed by
/// [`normalize_url_path`] (a `..` above the root is discarded), and re-encoded
/// with the canonical set, keeping reserved escapes where the scheme does.
fn canonical_path(url: &Url, path: &[u8]) -> String {
    let encode_set = canonical_path_set(url);
    if keeps_reserved_escapes(url.scheme()) {
        let (resolved, _) = normalize_url_path(&encode_path_tokens(path, encode_set), false);
        // Every byte is ASCII: `encode_path_tokens` escapes the rest.
        String::from_utf8_lossy(&resolved).into_owned()
    } else {
        let decoded = percent_decode(path).collect::<Vec<u8>>();
        let (resolved, _) = normalize_url_path(&decoded, url_drive_is_root(url));
        percent_encode(&resolved, encode_set).collect::<String>()
    }
}

/// Whether an escape and the character it encodes name different objects in
/// this scheme's paths.
///
/// True for `http` and `https`: the path goes to an origin server as written,
/// and RFC 3986 §2.2 lets the server give a reserved character and its escape
/// different meanings. A CloudFront-fronted S3 bucket serves `a%2Bb` and
/// redirects `a+b` elsewhere. So [`canonicalize`] keeps every escape of a
/// character that is not unreserved, except `%2F`, which stays a separator.
///
/// False for every other scheme. There the path is an object key or a file
/// name that the backend decodes, so `a%2Bb` and `a+b` are two spellings of the
/// key `a+b`, and [`canonicalize`] spells both `a+b`.
#[must_use]
pub fn keeps_reserved_escapes(scheme: &str) -> bool {
    matches!(scheme, "http" | "https")
}

/// Whether [`canonicalize`] keeps an escape of `byte` on a path whose escapes
/// are significant ([`keeps_reserved_escapes`]): every ASCII byte that is not
/// unreserved and not the separator `/`. An escape of a non-ASCII byte is
/// spelled the same whether decoded or not, so it is not "kept".
#[must_use]
pub fn keeps_escape(byte: u8) -> bool {
    byte.is_ascii() && !is_unreserved(byte) && byte != b'/'
}

/// Re-encode a serialized path one token at a time for a scheme whose escapes
/// are significant ([`keeps_reserved_escapes`]), without moving any separator.
///
/// - An escape of an unreserved character or `/` decodes, and is re-encoded
///   only if `encode_set` requires it: `%41` becomes `A`, `%2F` becomes `/`.
/// - Any other escape stays an escape with uppercase hex: `%2b` becomes `%2B`.
/// - A literal byte, including a `%` that does not start a valid escape, is
///   encoded with `encode_set`.
///
/// The output gains or loses a `/` or `.` only where an escape of one was
/// decoded, because `encode_set` contains neither. So the separator and
/// dot-segment normalization that follows gives the node it gives on the
/// fully decoded path.
fn encode_path_tokens(path: &[u8], encode_set: &'static AsciiSet) -> Vec<u8> {
    let push = |byte: u8, out: &mut Vec<u8>| {
        out.extend(percent_encode(&[byte], encode_set).flat_map(str::bytes));
    };
    let mut out = Vec::with_capacity(path.len());
    let mut i = 0;
    while i < path.len() {
        if path[i] == b'%'
            && i + 2 < path.len()
            && path[i + 1].is_ascii_hexdigit()
            && path[i + 2].is_ascii_hexdigit()
        {
            let decoded = percent_decode(&path[i..i + 3]).next().unwrap();
            if keeps_escape(decoded) {
                out.push(b'%');
                out.extend(path[i + 1..i + 3].iter().map(u8::to_ascii_uppercase));
            } else {
                push(decoded, &mut out);
            }
            i += 3;
        } else {
            push(path[i], &mut out);
            i += 1;
        }
    }
    out
}

/// Collapse runs of `/` into one, in place. A single trailing `/` is untouched:
/// `docs` and `docs/` name one node, but on a flat store they may be two
/// objects, so the caller's spelling has to survive for the backend to choose
/// between them.
///
/// **Unlike the escape sets, this is not scheme-scoped, and the reason is that
/// scoping it cannot be made correct.** Whether a backend distinguishes `a//b`
/// from `a/b` is not a property of the scheme:
///
/// - a filesystem collapses the run, so `file:` must;
/// - S3, GCS and Nucleus keep it as literal key bytes, so `s3:` need not;
/// - **Azure does both**, selected by the `hierarchical_namespace` flag on the
///   *connection* (`plugin-azure/src/config.rs:47`). One scheme, two behaviours,
///   chosen by operator config.
///
/// A matcher that preserves the empty segment while the backend collapses it is
/// *finer* than the backend, which is the direction that defeats a deny rather
/// than over-denying it — the bypass this closes. Since the scheme cannot tell
/// us which case we are in, the rule has to be uniform, and it has to be the
/// coarse one: collapsing everywhere makes the matcher no finer than any
/// backend, so it can only ever over-deny.
///
/// The cost is that an object whose key genuinely contains `//` stops being
/// addressable through ovstorage. That is the same cost already accepted for
/// keys containing dot segments and literal `%2F`, and it gets the same
/// treatment — the emitter's round-trip check drops such a key from listings
/// with a `warn!` rather than handing out an address that names something else.
/// The three published plugin contracts state this rule rather than the
/// byte-for-byte preservation an author would otherwise implement to:
/// `docs/public/plugin-storage/README.md`,
/// `docs/public/plugin-storage/CONFORMANCE.md` and
/// `ovstorage-core/ovstorage-plugin/README.md`.
fn collapse_empty_segments(path: &mut Vec<u8>) {
    let mut previous_was_slash = false;
    path.retain(|byte| {
        let is_slash = *byte == b'/';
        let keep = !(is_slash && previous_was_slash);
        previous_was_slash = is_slash;
        keep
    });
}

/// Resolve `reference` against `base` by the address rule: RFC 3986 §5.2
/// classification and merging, reading each path as canonicalization reads an
/// absolute address. `%2F` is a separator in the base and reference paths (so
/// `child.usd` against `s3://bucket/dir%2Fstage.usd` gives
/// `s3://bucket/dir/child.usd`), unreserved escapes decode (so `%2e` is a dot
/// and `%43:` is the drive `C:`), and dot segments are removed the way a
/// browser does. So `%2e/../asset` against `s3://bucket/scenes/` gives
/// `s3://bucket/asset`, the node the absolute address
/// `s3://bucket/scenes/%2e/../asset` names. Other escapes keep their spelling,
/// and runs of `/` are left for canonicalization to collapse, except a leading
/// run on a target without an authority, which collapses so the result cannot
/// spell a host neither input supplied (`%2Fevil/y` against `broker:/x` gives
/// `broker:/evil/y`).
///
/// Reuses [`remove_dot_segments_checked`] so address canonicalization, the CLI
/// relative-reference resolver, and the shared test-vector runners share one
/// §5.2.4 implementation.
///
/// # Errors
///
/// [`crate::ErrorCode::InvalidArgument`] when the resolved path would climb
/// above its root, and, for a reference that takes the base's scheme, exactly
/// when [`try_canonicalize_parsed`] refuses the reference's absolute spelling:
/// the target's scheme and authority, then the base directory (read with `%2F`
/// as a separator) followed by the reference path as written. A reference with
/// its own scheme is its own absolute spelling, which the caller parses. So a
/// reference is refused where the address it spells is: `../../c.usd` against `s3://bucket/a/b.usd` and
/// `/%43:/../asset` against `file:///C:/work/` climb above the root, `..//srv/x`
/// against `file:/work/` leaves an RFC 3986 resolver a `//srv` it reads as a
/// host, and `/./C:/..` against `file://srv/share/` names a drive letter under
/// a host to a URL parser.
#[doc(hidden)]
pub fn resolve_rfc3986_reference(base: &str, reference: &str) -> crate::Result<String> {
    let mut refusal = None;
    let resolved = resolve_rfc3986_reference_with(base, reference, |target, path, spelled| {
        if let (Some(scheme), true) = (target.scheme, target.from_base) {
            refusal = refusal
                .take()
                .or_else(|| absolute_spelling_refusal(scheme, target.authority, spelled));
        }
        let local_drive = drive_is_root(target.scheme.unwrap_or_default(), target.authority);
        let (mut resolved, escapes_root) =
            remove_dot_segments_checked(&decode_unreserved(path.as_bytes()), local_drive);
        if escapes_root && refusal.is_none() {
            refusal = Some(PathRefusal::EscapesRoot.error());
        }
        if target.authority.is_none() && resolved.starts_with(b"//") {
            let run = resolved.iter().take_while(|&&byte| byte == b'/').count();
            resolved.drain(..run - 1);
        }
        // Only unreserved escapes decode, so every byte stays where its UTF-8
        // sequence was.
        String::from_utf8(resolved).expect("remove_dot_segments preserves UTF-8 boundaries")
    });
    match refusal {
        Some(refusal) => Err(refusal),
        None => Ok(resolved),
    }
}

/// Why the absolute address `scheme:[//authority]path` is refused, if it is.
/// An authority-less `path` that starts with `//` cannot be spelled without
/// gaining an authority, so it is refused as such. An opaque target is not
/// refused here.
fn absolute_spelling_refusal(
    scheme: &str,
    authority: Option<&str>,
    path: &str,
) -> Option<crate::Error> {
    let spelling = match authority {
        Some(authority) => format!("{scheme}://{authority}{path}"),
        None if path.starts_with("//") => {
            return Some(PathRefusal::IntroducesAuthority.error());
        }
        None => format!("{scheme}:{path}"),
    };
    let url = match Url::parse(&spelling) {
        Ok(url) => url,
        Err(err) => {
            return Some(crate::Error::new(
                crate::ErrorCode::InvalidArgument,
                format!("resolved address is not a URL: {err}"),
            ));
        }
    };
    // An opaque target (`g:h`) has no path to resolve; whether it is an
    // address at all is for whoever parses the result.
    if url.cannot_be_a_base() {
        return None;
    }
    try_canonicalize_parsed(&spelling, url).err()
}

/// Read `%2F` in a path as a separator, in either hex case.
fn decode_path_separators(path: &str) -> String {
    path.replace("%2F", "/").replace("%2f", "/")
}

/// The scheme and authority a resolved reference ends up with.
struct ReferenceTarget<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    /// Whether the scheme is the base's, so the reference alone does not spell
    /// an absolute address.
    from_base: bool,
}

/// RFC 3986 §5.2.2 and §5.2.3, with `%2F` decoded to a separator in each path
/// once its reference has been classified (a reference spelled `%2Fx` is still
/// relative). `normalize_path` runs on every target path that §5.2.2 passes
/// through `remove_dot_segments`, and gets that path twice: as merged with
/// `%2F` decoded, and as the absolute address spells it, the base directory
/// (split where `%2F` separates) followed by the reference path as written.
fn resolve_rfc3986_reference_with(
    base: &str,
    reference: &str,
    mut normalize_path: impl FnMut(ReferenceTarget<'_>, &str, &str) -> String,
) -> String {
    let b = split_rfc3986(base);
    let r = split_rfc3986(reference);
    let r_path = decode_path_separators(r.path);

    let (t_scheme, t_authority, t_path, t_query) = if let Some(r_scheme) = r.scheme {
        let target = ReferenceTarget {
            scheme: Some(r_scheme),
            authority: r.authority,
            from_base: false,
        };
        let t_path = normalize_path(target, &r_path, r.path);
        (
            Some(r_scheme.to_owned()),
            r.authority.map(str::to_owned),
            t_path,
            r.query.map(str::to_owned),
        )
    } else {
        let (t_authority, t_path, t_query) = if let Some(r_authority) = r.authority {
            let target = ReferenceTarget {
                scheme: b.scheme,
                authority: Some(r_authority),
                from_base: true,
            };
            let t_path = normalize_path(target, &r_path, r.path);
            (
                Some(r_authority.to_owned()),
                t_path,
                r.query.map(str::to_owned),
            )
        } else {
            let (t_path, t_query) = if r.path.is_empty() {
                (b.path.to_owned(), r.query.or(b.query).map(str::to_owned))
            } else {
                let (merged, spelled) = if r.path.starts_with('/') {
                    (r_path, r.path.to_owned())
                } else {
                    let base_path = decode_path_separators(b.path);
                    (
                        merge_rfc3986_paths(b.authority.is_some(), &base_path, &r_path),
                        merge_rfc3986_paths(b.authority.is_some(), &base_path, r.path),
                    )
                };
                let target = ReferenceTarget {
                    scheme: b.scheme,
                    authority: b.authority,
                    from_base: true,
                };
                (
                    normalize_path(target, &merged, &spelled),
                    r.query.map(str::to_owned),
                )
            };
            (b.authority.map(str::to_owned), t_path, t_query)
        };
        (b.scheme.map(str::to_owned), t_authority, t_path, t_query)
    };

    recompose_rfc3986(
        t_scheme.as_deref(),
        t_authority.as_deref(),
        &t_path,
        t_query.as_deref(),
        r.fragment,
    )
}

struct Rfc3986Components<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

fn split_rfc3986(uri: &str) -> Rfc3986Components<'_> {
    let (before_frag, fragment) = match uri.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (uri, None),
    };
    let (before_query, query) = match before_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (before_frag, None),
    };
    let (scheme, hier) = match before_query.find(':') {
        Some(colon)
            if colon > 0
                && before_query.as_bytes()[0].is_ascii_alphabetic()
                && before_query[..colon]
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')) =>
        {
            (Some(&before_query[..colon]), &before_query[colon + 1..])
        }
        _ => (None, before_query),
    };
    let (authority, path) = if let Some(after_slashes) = hier.strip_prefix("//") {
        match after_slashes.find('/') {
            Some(slash) => (Some(&after_slashes[..slash]), &after_slashes[slash..]),
            None => (Some(after_slashes), ""),
        }
    } else {
        (None, hier)
    };
    Rfc3986Components {
        scheme,
        authority,
        path,
        query,
        fragment,
    }
}

fn merge_rfc3986_paths(base_has_authority: bool, base_path: &str, ref_path: &str) -> String {
    if base_has_authority && base_path.is_empty() {
        format!("/{ref_path}")
    } else if let Some(last_slash) = base_path.rfind('/') {
        format!("{}{ref_path}", &base_path[..=last_slash])
    } else {
        ref_path.to_owned()
    }
}

fn recompose_rfc3986(
    scheme: Option<&str>,
    authority: Option<&str>,
    path: &str,
    query: Option<&str>,
    fragment: Option<&str>,
) -> String {
    let mut out = String::new();
    if let Some(s) = scheme {
        out.push_str(s);
        out.push(':');
    }
    if let Some(a) = authority {
        out.push_str("//");
        out.push_str(a);
    }
    out.push_str(path);
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(spelling: &str) -> Url {
        canonicalize(Url::parse(spelling).unwrap())
    }

    #[test]
    fn http_paths_keep_every_escape_but_unreserved_ones_and_the_separator() {
        for scheme in ["https://h", "http://h"] {
            for (raw, expected) in [
                // A CloudFront-backed registry serves `%2B` and redirects `+`.
                ("/pkg-1.0%2Blx64.zip", "/pkg-1.0%2Blx64.zip"),
                ("/a%2bb", "/a%2Bb"),
                (
                    "/a%2Cb%3Bc%3Dd%26e%40f%3Ag%21h%24i%27j%28k%29l%2Am",
                    "/a%2Cb%3Bc%3Dd%26e%40f%3Ag%21h%24i%27j%28k%29l%2Am",
                ),
                ("/a%5Bb%5D%7cc", "/a%5Bb%5D%7Cc"),
                // A literal reserved character is its own spelling.
                ("/a+b", "/a+b"),
                // Unreserved escapes decode; others keep their escape.
                ("/%41%7e%2D%2e%5F", "/A~-._"),
                ("/a%20b%25c%22d", "/a%20b%25c%22d"),
                // `%2F` is still a separator, so traversal resolves as before.
                ("/a%2Fb", "/a/b"),
                ("/x/a%2B/../b", "/x/b"),
                ("/x/%2E%2E/a%2Bb", "/a%2Bb"),
            ] {
                let url = format!("{scheme}{raw}");
                assert_eq!(canon(&url).as_str(), format!("{scheme}{expected}"), "{url}");
                assert_eq!(
                    canon(canon(&url).as_str()),
                    canon(&url),
                    "{url} is a fixed point"
                );
            }
        }
    }

    #[test]
    fn key_and_file_paths_decode_reserved_escapes_onto_the_key() {
        // The path is a key or file name the backend decodes, so a reserved
        // escape and its literal character are one object.
        for (raw, expected) in [
            ("s3://b/a%2Bb", "s3://b/a+b"),
            ("gs://b/a%2Cb%3Bc", "gs://b/a,b;c"),
            ("omniverse://h/a%2Bb", "omniverse://h/a+b"),
            ("file:///tmp/a%2Bb", "file:///tmp/a+b"),
            ("file:///C%3A/data/x", "file:///C:/data/x"),
        ] {
            assert_eq!(canon(raw).as_str(), expected, "{raw}");
        }
        assert!(keeps_reserved_escapes("https"));
        assert!(!keeps_reserved_escapes("s3"));
    }

    #[test]
    fn a_raw_dot_dot_over_an_encoded_slash_is_read_from_the_raw_spelling() {
        // `Url::parse` spends the raw `..` on the whole `%2B%2Fx` segment; the
        // rule decodes `%2F` first and spends it on `x`, keeping `%2B`, and
        // the path is canonicalized from the raw spelling.
        let raw = "https://h/%2B%2Fx/../+//../f";
        assert_eq!(
            try_canonicalize_parsed(raw, Url::parse(raw).unwrap())
                .unwrap()
                .as_str(),
            "https://h/%2B/+/f"
        );
        // Unreserved-escaped dot segments that agree with raw removal are
        // still accepted.
        let fine = "https://h/a/b/%2e%2e/c/%2e/d%2B";
        assert_eq!(
            try_canonicalize_parsed(fine, Url::parse(fine).unwrap())
                .unwrap()
                .as_str(),
            "https://h/a/c/d%2B"
        );
    }

    #[test]
    fn case_fold_path_changes_only_ascii_path_spelling() {
        for (raw, expected) in [
            ("file:///C:/Data/MiXeD.txt", "file:///c:/data/mixed.txt"),
            (
                "s3://Host/Ä/É/Z?Version=ABC",
                "s3://Host/%c3%84/%c3%89/z?Version=ABC",
            ),
            (
                "https://User:Pass@Host:8443/A%3FB?Pin=UP#Frag",
                "https://User:Pass@host:8443/a%3fb?Pin=UP#Frag",
            ),
        ] {
            let url = Url::parse(raw).unwrap();
            let folded = case_fold_path(&url);
            assert_eq!(folded.as_str(), expected);
            assert_eq!(folded.scheme(), url.scheme());
            assert_eq!(folded.host_str(), url.host_str());
            assert_eq!(folded.query(), url.query());
            assert_eq!(folded.fragment(), url.fragment());
            assert_eq!(case_fold_path(&folded), folded);
        }
    }

    #[test]
    fn case_fold_path_preserves_opaque_urls() {
        let url = Url::parse("data:MiXeD?Query=UP#Frag").unwrap();
        assert_eq!(case_fold_path(&url), url);
    }

    /// The authority half, asserted directly rather than through
    /// [`parsing_preserves_node`]'s corpus.
    ///
    /// It is public and has a caller — the `file` backend's config boundary —
    /// that asks it and nothing else, so a hole here is not covered by the node
    /// predicate's rows. The rows below are the ones a scan for `scheme://`
    /// cannot see: on a folding scheme a raw `\` decides where the authority
    /// begins, so it can destroy one, create one, or hide one from the scan,
    /// with no `//` in the string at all.
    #[test]
    fn the_authority_predicate_sees_an_authority_the_raw_scan_cannot() {
        for (raw, becomes) in [
            // A share whose first segment is a drive letter. `url` 2.5.8
            // destroyed the host on all three (`file:///C:/data/`); 2.5.9 keeps
            // it, and the spelling is still a local disk to every parser that
            // follows the older URL Standard text, so it is refused on its
            // shape. The first is the UNC share a Windows operator writes.
            (r"file:\\server\C:\data\", "file://server/C:/data/"),
            (r"file:/\server/C:/data/", "file://server/C:/data/"),
            ("file://server/C:/data/", "file://server/C:/data/"),
            // Destroyed outright, with no drive letter involved.
            ("s3://:@/x", "s3:///x"),
            // Created out of what reads as a path.
            (r"file:\\server\share\x", "file://server/share/x"),
            (r"https:/\evil.example.com/x", "https://evil.example.com/x"),
            ("https:///evil.example.com/x", "https://evil.example.com/x"),
            // The `\` that TERMINATES the authority rather than introducing
            // it. The raw scan knows only `/?#`, so it reads past the `\` and
            // reports an authority of `server\C:` or `user\name@h` — while the
            // parser stops at the `\` and takes what precedes it. These are
            // the rows that make the narrowing to the authority region a
            // narrowing rather than a hole.
            (r"file://server\C:/x", "file://server/C:/x"),
            (r"https://user\name@h/x", "https://user/name@h/x"),
            // ONE leading separator, both spellings. A scheme that skips the
            // extra slash reads the first path segment as a host, so this is
            // the same Fill hazard as `https:///evil.example.com/x` — and the
            // `\` is not what does it, which is why the answer comes from the
            // parsed host rather than from a rule about backslashes.
            (r"https:\evil.example.com/x", "https://evil.example.com/x"),
            ("https:/evil.example.com/x", "https://evil.example.com/x"),
            ("ws:/evil/x", "ws://evil/x"),
            // No separator at all, which the same arm answers.
            ("https:evil.example.com/x", "https://evil.example.com/x"),
            // A byte the parser DELETES, which moves every boundary a raw scan
            // looks for. The first spells a host that only appears once the
            // tab is gone; the third hides the scheme from the scan as well,
            // since the raw string's first `:` is preceded by `" file"`.
            ("file:/\t/server/C:/data/", "file://server/C:/data/"),
            ("file:/\t\\server\\C:\\data\\", "file://server/C:/data/"),
            (" file:\\\\server\\C:\\data\\", "file://server/C:/data/"),
        ] {
            assert_eq!(
                Url::parse(raw).map(|url| url.to_string()).as_deref(),
                Ok(becomes),
                "{raw:?}"
            );
            assert!(
                !parsing_preserves_authority(raw),
                "{raw:?} moves its authority to {becomes:?} and must be refused"
            );
        }

        for raw in [
            // No authority for either rewrite to move — the published minimal
            // form of a file root, which is why this predicate exists apart
            // from the node one. `file:` is a special scheme that does NOT
            // fill, so one leading separator leaves it hostless and the arm
            // that refuses `https:/h/x` accepts these: the question is put to
            // the parser, not to the scheme list.
            "file:/data/",
            "file:/srv/public/",
            r"file:\data\x",
            "s3:/a/b",
            // An empty authority on the schemes that do not fill it.
            "file:///data/",
            "s3:///evil.example.com/x",
            // An authority that survives.
            "file://server/share/x",
            "file://localhost/data/",
            "s3://bucket/key",
            // Path rewrites are not this predicate's question — including the
            // `\` a Windows operator writes as a separator, which the parser
            // folds to `/` and which moves no authority. `file:///C:\data\`
            // parses to `file:///C:/data/`, byte for byte what the
            // forward-slash spelling parses to, and both have no host at all;
            // refusing it would reject a working local root and report a lost
            // authority for an address that never spelled one.
            r"file:///C:\data\",
            r"file:///tmp/a\b",
            "file:///srv/../data/",
            "s3://bucket/a/../b",
            // A `\` past the authority's end on a folding scheme. The query and
            // fragment need no exclusion of their own: the authority's
            // terminator is reached first.
            r"https://h/a?x=a\b",
            r"https://h/a#f\g",
            // A `\` on a scheme that does not fold: an ordinary key byte.
            r"s3://b/a\b",
            // Does not parse, so the question is unanswerable and the caller's
            // own parse gives the better diagnostic.
            "s3://a b/x",
        ] {
            assert!(
                parsing_preserves_authority(raw),
                "{raw:?} keeps its authority and must be accepted"
            );
        }
    }

    /// Every spelling the URL parser rewrites into a *different node* is
    /// refused, and the parsed form remembers none of them — which is why
    /// `canonicalize_preserves_node` cannot answer for any row here. Each is
    /// paired with its measured parse, so the assertion says what it is about.
    #[test]
    fn parsing_that_moves_the_node_is_refused() {
        for (raw, parses_to) in MOVED_BY_PARSING {
            assert!(
                !parsing_preserves_node(raw),
                "{raw:?} must be refused: the parser rewrites it to {:?}",
                Url::parse(raw).map(|url| url.to_string())
            );
            // The table names what each row BECOMES. That is a prompt for a
            // human, not a proof: a deliberate normalization is byte-different
            // while naming the same object, so `assert_ne!` cannot tell the
            // two apart and does not try. What it does catch is a row that is
            // its own parse — a refusal of something the parser leaves alone
            // entirely. The mechanical guard against over-refusal is the
            // `kept` corpus below, and the reason to write `parses_to` down is
            // that four refusals on this PR reached a spelling the parser
            // normalizes on purpose, and each would have had to be entered
            // here beside an object a reader can compare it to.
            assert_eq!(
                Url::parse(raw).map(|url| url.to_string()).as_deref(),
                Ok(*parses_to),
                "{raw:?}"
            );
            assert_ne!(raw, parses_to, "{raw:?} is its own parse, not a retarget");
        }
        // Every scheme whose parser folds `\`, not just the one with a row
        // above: dropping four of the six from `scheme_folds_backslash` left
        // the suite green, because only `https` was exercised.
        for scheme in ["ftp", "file", "http", "https", "ws", "wss"] {
            let raw = format!("{scheme}://host/a\\b");
            assert!(
                !parsing_preserves_node(&raw),
                "{raw:?} must be refused: the parser folds it to {:?}",
                Url::parse(&raw).map(|url| url.to_string())
            );
        }
    }

    /// Every spelling [`parsing_that_moves_the_node_is_refused`] refuses.
    ///
    /// Shared with [`a_serialized_url_is_never_refused`] so that the property
    /// test cannot be narrower than the refusal it claims to bound. It was:
    /// the property was asserted over a hand-picked six of these, and the row
    /// it left out was a counterexample to the property as first written.
    const MOVED_BY_PARSING: &[(&str, &str)] = &[
        // Dot segments, raw and in the two `%2e` spellings the URL Standard
        // also reads as dots.
        (
            "s3://bucket/public/../private/secret",
            "s3://bucket/private/secret",
        ),
        (
            "s3://bucket/public/%2e%2e/private/secret",
            "s3://bucket/private/secret",
        ),
        (
            "s3://bucket/public/%2E%2E/private/secret",
            "s3://bucket/private/secret",
        ),
        // A single-dot segment.
        ("s3://bucket/a/./b", "s3://bucket/a/b"),
        // ASCII TAB, LF and CR are removed from anywhere in the input, which
        // joins two segments' bytes into one — and can equally manufacture a
        // dot segment out of a key that has none, which is what the last row
        // shows: two ordinary segments become an escape to the bucket root.
        ("s3://bucket/a\tb", "s3://bucket/ab"),
        ("s3://bucket/a\nb", "s3://bucket/ab"),
        ("s3://bucket/a\rb", "s3://bucket/ab"),
        ("s3://bucket/team/.\t./private", "s3://bucket/private"),
        // A leading or trailing space is trimmed, so a key that really ends in
        // one names a different object.
        ("s3://bucket/file.txt ", "s3://bucket/file.txt"),
        (" s3://bucket/file.txt", "s3://bucket/file.txt"),
        // `\` folds to `/` on a special scheme: one segment becomes two.
        ("https://host/a\\b", "https://host/a/b"),
        // No `scheme://`, so where the path begins is a guess.
        ("file:/a/../b", "file:///b"),
        // A `file:` share with a drive-letter first segment is not here: `url`
        // 2.5.9 stopped discarding its host, so its parse is its own
        // serialization and the property below cannot hold for it. It is
        // refused on its shape instead, in `AMBIGUOUS_FILE_SHARES`.
        //
        // A destruction with no drive letter and no `file:`. The raw
        // spelling names an authority and the parse has none, which is why the
        // authority predicate asks the parser rather than the scheme.
        ("s3://:@/x", "s3:///x"),
        // A raw `\` in a non-special PORT used to be here, parsing to
        // `s3://corp/\secret/`. `url` 2.5.9 refuses it with `InvalidPort`, so
        // it has no parse to pin; it is in `NO_LONGER_PARSED`, which still
        // requires the refusal.
        //
        // The empty authority, which the parser fills from the first path
        // segment on the schemes that promote — the drive-letter rewrite in the
        // opposite direction. `s3:///…` and `file:///…` do not promote and are
        // in the accept corpus.
        ("https:///evil.example.com/x", "https://evil.example.com/x"),
        // A tab INSIDE THE SCHEME, which the raw split cannot see: the parser
        // removes it, reads `https`, and folds the backslash. Only the
        // whitespace clause running first catches this, so the row pins the
        // clause ordering as much as the clauses.
        ("htt\tps://host/a\\b", "https://host/a/b"),
    ];

    /// `file:` shares whose first path segment is a Windows drive letter, each
    /// with its measured `url` 2.5.9 parse.
    ///
    /// Two groups, refused for different historical reasons:
    ///
    /// - The rows with a literal drive letter (`C:`, `C|`, after any dot
    ///   segment or deleted whitespace) parsed to a hostless `file:///C:/…`
    ///   under `url` 2.5.8, which is how they used to be refused: the raw
    ///   authority was compared with a parsed host that was gone. 2.5.9 keeps
    ///   the host, so that comparison sees nothing, and the spelling still
    ///   means a local disk to any reader following the older URL Standard
    ///   text.
    /// - The `%43` rows never lost their host, under either release: no parser
    ///   reads `%43` as a drive letter. They become one only once RFC 3986
    ///   decodes the unreserved `%43` to `C`, which is why the shape check runs
    ///   on the normalized segment (2.5.8 caught them the same way, through
    ///   `file_normalization_preserves_authority`).
    ///
    /// These rows pin the refusal to the shape (`file_share_names_drive_letter`),
    /// with no parser rewrite to lean on.
    ///
    /// This is the one exception to `a_serialized_url_is_never_refused`, and
    /// it is deliberate: the serialization of each row still names a drive
    /// letter on a share, so it is refused too, at every boundary. A plugin
    /// that means a directory called `C:` on a share can still say so: the
    /// canonical spelling is `C%3A`, which every reader parses as a directory.
    const AMBIGUOUS_FILE_SHARES: &[(&str, &str)] = &[
        ("file://srv/C:", "file://srv/C:"),
        ("file://srv/C:/x", "file://srv/C:/x"),
        ("file://srv/c:/x", "file://srv/c:/x"),
        // The pipe spelling, which the parser still rewrites to `:`.
        ("file://srv/C|/x", "file://srv/C:/x"),
        // `%43` is an unreserved `C`, so RFC 3986 normalization reads these as
        // the two spellings above. The parser does not, which is why they
        // need the shape check on the normalized segment.
        ("file://srv/%43:", "file://srv/%43:"),
        ("file://srv/%43:/x", "file://srv/%43:/x"),
        ("file://srv/%43|/x", "file://srv/%43|/x"),
        // A drive letter reached by resolving a dot segment.
        ("file://srv/x/../C:/y", "file://srv/C:/y"),
        ("file://srv/%2e%2e/C:/y", "file://srv/C:/y"),
        // Whitespace the parser deletes or trims, so the raw scan reads a
        // different string from the one parsed: a tab inside the drive letter,
        // inside the host, and around the whole address.
        ("file://srv/C\t:/x", "file://srv/C:/x"),
        ("file://srv/\tC|/x", "file://srv/C:/x"),
        ("file://s\trv/C:/x", "file://srv/C:/x"),
        (" file://srv/C:/x", "file://srv/C:/x"),
        ("file://srv/C:/x\n", "file://srv/C:/x"),
        // The spellings a Windows operator writes for a UNC path.
        (r"file:\\srv\C:\x", "file://srv/C:/x"),
        (r"file://srv\C:/x", "file://srv/C:/x"),
    ];

    /// Every drive-letter share is refused at each boundary that sees it:
    /// both raw predicates, the raw-string canonicalizer, and the typed one —
    /// and so is its serialization, which is the property `url` 2.5.9 broke.
    #[test]
    fn a_file_share_naming_a_drive_letter_is_refused_on_its_shape() {
        for (raw, parses_to) in AMBIGUOUS_FILE_SHARES {
            let url = Url::parse(raw).unwrap();
            assert_eq!(url.as_str(), *parses_to, "{raw:?}");
            assert!(
                url.host_str().is_some(),
                "{raw:?} keeps its host in url 2.5.9"
            );
            assert!(!parsing_preserves_authority(raw), "{raw:?}");
            assert!(!parsing_preserves_node(raw), "{raw:?}");
            // Both fallible entry points refuse it, and say why: the drive
            // letter, and the two spellings that do mean one thing.
            for err in [
                try_canonicalize_parsed(raw, url.clone())
                    .expect_err(&format!("{raw:?} must be refused")),
                try_canonicalize(url.clone()).expect_err(&format!("{raw:?} must be refused")),
            ] {
                assert_eq!(err.code(), crate::ErrorCode::InvalidArgument, "{raw:?}");
                for needle in ["drive letter", "host `srv`", "file:///C:/", "C%3A", "C%7C"] {
                    assert!(err.message().contains(needle), "{raw:?}: {}", err.message());
                }
            }
            assert!(!canonicalize_preserves_node(&url), "{raw:?}");
            let serialized = url.as_str();
            assert!(!parsing_preserves_authority(serialized), "{serialized:?}");
            assert!(!parsing_preserves_node(serialized), "{serialized:?}");
        }

        // The neighbours that must stay accepted. The escaped colon and pipe
        // are directories on the share to every reader, and are what the
        // canonicalizer emits for one; `C:x` and `CC:` are not drive letters
        // to any parser; `localhost` is dropped by every parser, so its drive
        // letter is the local disk to all of them; a drive letter past the
        // first segment is an ordinary name; and a hostless drive is the
        // canonical spelling of a Windows path.
        for raw in [
            "file://srv/C%3A/x",
            "file://srv/C%7C/x",
            "file://srv/C:x/y",
            "file://srv/CC:/y",
            "file://srv/share/C:/y",
            "file://localhost/C:/x",
            "file:///C:/x",
        ] {
            assert!(parsing_preserves_authority(raw), "{raw:?}");
            assert!(parsing_preserves_node(raw), "{raw:?}");
            let canonical = try_canonicalize_parsed(raw, Url::parse(raw).unwrap())
                .unwrap_or_else(|e| panic!("{raw:?} must be accepted: {}", e.message()));
            assert!(canonicalize_preserves_node(&canonical), "{raw:?}");
            assert!(
                parsing_preserves_node(canonical.as_str()),
                "{raw:?} canonicalizes to {canonical}, which must be accepted"
            );
        }
    }

    /// Spellings `parsing_preserves_node` refuses that `url` 2.5.9 no longer
    /// parses at all.
    ///
    /// They used to be in `MOVED_BY_PARSING` with their 2.5.8 parse. They
    /// stay refused by the predicate, because its answer must not depend on
    /// which parser release is pinned: 2.5.8 moved `\secret` from the port to
    /// the path, and a string predicate that answered "preserved" here would
    /// be wrong again the next time a release relaxes the port state.
    const NO_LONGER_PARSED: &[&str] = &["s3://corp:\\secret/", "s3://corp:\\secret%2F..%2F../"];

    #[test]
    fn spellings_the_parser_now_refuses_stay_refused() {
        for raw in NO_LONGER_PARSED {
            assert_eq!(
                Url::parse(raw),
                Err(url::ParseError::InvalidPort),
                "{raw:?}"
            );
            assert!(!parsing_preserves_node(raw), "{raw:?}");
        }
    }

    /// The honest half, and it is the half that decides whether the refusal
    /// above is affordable. Nothing a plugin can build as a `Url` may be
    /// refused, so every row here is either a `Url` serialization or one of
    /// the spellings `canonicalize` normalizes harmlessly.
    #[test]
    fn parsing_that_preserves_the_node_is_accepted() {
        let kept = [
            // The plain case, and the trailing-slash directory form.
            "s3://bucket/team/file.txt",
            "s3://bucket/team/",
            // **Spellings the parser normalizes ON PURPOSE.** These are the
            // rows this test exists for: a refusal derived from an
            // enumeration of what the parser *does* keeps reaching one of
            // them, because a deliberate normalization and a destructive
            // rewrite look identical from the enumeration's side. Three
            // separate clauses on this PR over-reached onto this class, so a
            // new row belongs here whenever one is added to the refusal.
            //
            // `file://localhost/x` and `file:///x` are the same local file by
            // the URL Standard's own rule, and `FileBackend::file_path`
            // accepts the spelling. The host case and the empty authority
            // path are `canonicalize`'s own business.
            "file://localhost/tmp/data.csv",
            "file://LOCALHOST/tmp/data.csv",
            // `localhost` WITH a drive letter, which is the interesting row:
            // the parser drops the authority here too, and it still names the
            // same local file, so the exclusion must not be conditioned on the
            // absence of a drive letter. Measured — this parses to
            // `file:///C:/x`, while `file://server/C:/x` parsing to the same
            // string is a remote share renamed to a local disk and is refused.
            "file://localhost/C:/x",
            "omniverse://SERVER/p",
            "omniverse://host",
            // An escape set the parser re-spells, and an escaped separator —
            // the latter is caught by `canonicalize_preserves_node` instead,
            // which is where it belongs.
            "s3://bucket/a%7bb",
            "s3://bucket/public%2F..%2Fprivate/secret",
            // A dot segment in the QUERY is an ordinary value: the parser does
            // not resolve it, so refusing it would reject a working address.
            "https://host/a?from=../b",
            "https://host/a#../b",
            // A backslash is an ordinary key byte on a non-special scheme, and
            // `s3://bucket/data\ok` names the key it spells.
            "s3://bucket/data\\ok",
            // And on a SPECIAL scheme it is still ordinary in the query and
            // the fragment, where the parser does not fold it. Both are
            // byte-identical to their own `Url` serialization, so refusing
            // them would refuse an address a plugin cannot avoid emitting.
            "https://host/a?x=a\\b",
            "https://host/a#f\\g",
            // An interior space survives as `%20`, so the two forms agree.
            "s3://bucket/pub x",
            // A `..` that is part of a segment rather than the whole of it.
            "s3://bucket/..leading/trailing..",
            // No path to inspect at all — including one whose QUERY holds a
            // path-shaped dot segment. Narrowing the authority bound to `/`
            // alone would locate a "path" of `/a/../c` inside this query and
            // refuse it; the row exists so that bound cannot be dropped.
            "s3://bucket",
            "s3://bucket?versionId=7",
            "s3://bucket?next=/a/../c",
            // No `scheme://`, and the parser rewrites nothing: this is its own
            // serialization, so it names the node it spells. A boundary that
            // requires an authority refuses it on that ground instead.
            "s3:/a/b",
            "s3:reader@bucket/team/file.txt",
            // A `file:` host that survives, next to the two drive-letter
            // spellings that do not.
            "file://server/x",
            // An EMPTY authority on the two schemes that do not promote the
            // first path segment to the host. These are the rows that make the
            // promotion clause affordable: `file:///…` is the ordinary spelling
            // of every local root, and refusing it would refuse the file
            // backend's own addresses.
            "file:///tmp/data.csv",
            "s3:///evil.example.com/x",
            // A raw `\` in USERINFO on a non-special scheme, and its escaped
            // serialization. Both are accepted: the byte sits before the last
            // `@`, where the parser does not terminate the authority, so the
            // scan and the parse agree about where the path begins. The policy
            // loader's guard draws the same boundary and has a row requiring
            // this exact spelling to load.
            "s3://DOMAIN\\alice@bucket/team/",
            "s3://us%5Cer@h/x",
            // Does not parse at all. The authority question is unanswerable for
            // it, and every caller parses next and gets the parser's own
            // diagnostic, which says what is actually wrong — so this predicate
            // must not claim it moved.
            "s3://a b/x",
        ];
        for raw in kept {
            assert!(
                parsing_preserves_node(raw),
                "{raw:?} must be accepted: it is a spelling no plugin can avoid"
            );
        }
        // The authority scan refuses a raw `\` on every scheme, and what makes
        // that affordable is that no `Url` serializes one there. The mechanism
        // differs by scheme class and both halves are asserted, because the
        // scan's own comment is only correct if both hold.
        //
        // Non-special: in the host/port region the byte never survives parsing,
        // so the refusal costs nothing. In userinfo it does survive, escaped —
        // and is accepted in both spellings, which is the narrowing itself.
        assert!(
            Url::parse("s3://co\\rp/x").is_err(),
            "a raw backslash in a non-special host must not parse at all"
        );
        assert_eq!(
            Url::parse("s3://us\\er@h/x").unwrap().as_str(),
            "s3://us%5Cer@h/x",
            "a raw backslash in non-special userinfo must come back escaped"
        );
        assert!(
            parsing_preserves_node("s3://us\\er@h/x"),
            "and the raw userinfo spelling itself must be accepted"
        );
        // Special: the parser folds it to `/` before the authority is
        // delimited, so the HOST moves — which is why these are refused by the
        // fold clause rather than by the authority scan, and why the scan's
        // load-bearing case is the non-special one.
        for (raw, host) in [
            ("https://co\\rp/x", "co"),
            ("https://us\\er@h/x", "us"),
            ("https://corp:\\secret/", "corp"),
        ] {
            assert_eq!(
                Url::parse(raw).unwrap().host_str(),
                Some(host),
                "{raw:?} moves its host"
            );
            assert!(!parsing_preserves_node(raw), "{raw:?} must be refused");
        }
    }

    /// A `Url`'s own serialization is accepted, for **every** input the test
    /// above refuses that has an authority.
    ///
    /// This is the affordability argument stated as a property rather than as
    /// prose: a plugin that builds its answer as a `Url` cannot reach the
    /// refusal, because the parser has already removed what the refusal looks
    /// for. Only a string-formatted address can, and every one of those was
    /// about to be silently moved.
    ///
    /// It iterates the same corpus as the refusal test rather than a list of
    /// its own, which is the only version of this test worth having: an
    /// earlier one walked a hand-picked six, and the row it happened to leave
    /// out — `s3:reader@bucket/team/file.txt` — is a counterexample to the
    /// property as it was then written. The authority-less rows are the
    /// exception and are carved out **by measurement**, not by omission: they
    /// are refused for having no locatable path region, and every
    /// returned-address boundary refuses that class in its own right, with a
    /// better diagnostic, before this predicate is consulted.
    ///
    /// The extra rows below the corpus are the converse case — spellings the
    /// parser leaves alone, which an over-broad refusal would reject. Two are
    /// a raw `\` in a query and in a fragment, which is exactly the defect
    /// this test caught when they were added.
    #[test]
    fn a_serialized_url_is_never_refused() {
        let extra = [
            "https://host/a?x=a\\b",
            "https://host/a#f\\g",
            "https://host/a?from=../b",
        ];
        let refused = MOVED_BY_PARSING.iter().map(|(raw, _)| *raw);
        for raw in refused.chain(extra) {
            let url = Url::parse(raw).unwrap();
            if url.cannot_be_a_base() {
                // Carved out above. Assert the reason rather than skipping
                // silently, so a row that stops being authority-less is not
                // quietly dropped from the property.
                assert!(
                    !parsing_preserves_node(url.as_str()),
                    "{raw:?} is authority-less and must be refused as such"
                );
                continue;
            }
            let serialized = url.to_string();
            assert!(
                parsing_preserves_node(&serialized),
                "{raw:?} serializes to {serialized:?}, which must be accepted"
            );
        }
    }

    /// The key form collapses the two spellings of an absent authority, which
    /// [`node_key`] treats as one node.
    ///
    /// It does not collapse everything `node_key` equates, and must not: the
    /// trailing slash is identity-bearing in a spelling, so `broker://` and
    /// `broker:///` stay distinct here while `node_key` calls them one node.
    /// [`node_spellings`] is the function that hands a consumer both.
    ///
    /// On a special scheme the parser hides the split — `file:/data/` parses as
    /// `file:///data/` — so it shows up only on the schemes ovstorage itself
    /// routes, which is where it matters: a broker route is spelled both ways
    /// in this very tree. Two keys for one node is the defect the userinfo
    /// strip exists to close, reached by another spelling: a write through one
    /// leaves the other's row live.
    #[test]
    fn the_key_form_collapses_every_spelling_of_one_node() {
        for (spellings, key) in [
            (["broker:/x", "broker:///x"], "broker:///x"),
            (["logical:/a/b", "logical:///a/b"], "logical:///a/b"),
            (["broker:/", "broker:///"], "broker:///"),
            // The userinfo half, which is the other thing this function
            // removes. The two cannot combine: a URL carrying userinfo and no
            // host does not parse at all (`s3://u:p@/x` is `EmptyHost`), which
            // is what makes the swallowed setter errors in `node_address`
            // unreachable rather than merely unlikely.
            (["s3://u:p@b/x", "s3://b/x"], "s3://b/x"),
            (["file:/data/", "file:///data/"], "file:///data/"),
        ] {
            let keys: Vec<String> = spellings
                .iter()
                .map(|raw| node_address(&Url::parse(raw).unwrap()))
                .collect();
            assert_eq!(keys[0], key, "{:?}", spellings[0]);
            assert_eq!(keys[1], key, "{:?}", spellings[1]);
            for (raw, keyed) in spellings.iter().zip(&keys) {
                let parsed = Url::parse(raw).unwrap();
                let reparsed = Url::parse(keyed).unwrap();
                assert_eq!(
                    node_key(&reparsed),
                    node_key(&parsed),
                    "{raw:?} and its own key name different nodes"
                );
            }
        }
        // The converse, so the collapse is not a rewrite of things that
        // differ: an authority that is present is left exactly where it is,
        // including the empty-segment and trailing-slash spellings, which are
        // `canonicalize`'s business and not this function's.
        for raw in [
            "s3://b/x",
            "s3://b/x/",
            "file://server/share/x",
            "broker:///a/b",
        ] {
            assert_eq!(node_address(&Url::parse(raw).unwrap()), raw, "{raw:?}");
        }
    }

    #[test]
    fn empty_authority_path_gains_trailing_slash() {
        assert_eq!(canon("omniverse://host").as_str(), "omniverse://host/");
    }

    #[test]
    fn non_empty_path_is_unchanged() {
        for spelling in ["s3://bucket/key", "file:///dir/file", "logical:///x/obj"] {
            let url = Url::parse(spelling).unwrap();
            assert_eq!(canon(spelling), url, "{spelling} must be stable");
        }
    }

    #[test]
    fn non_special_scheme_host_is_lowercased() {
        // The `url` crate leaves the host case and unreserved escapes as-typed
        // for non-special schemes; `canonicalize` decodes unreserved escapes and
        // folds the host to lowercase.
        let cases = [
            ("omniverse://SERVER", "omniverse://server/"),
            ("s3://BUCKET/Key", "s3://bucket/Key"), // path case preserved
            ("s3://%62ucket/Key", "s3://bucket/Key"), // unreserved host escape decoded
            ("logical://Host/x/obj", "logical://host/x/obj"),
            ("scheme://[FE80::1]/p", "scheme://[fe80::1]/p"), // IPv6 hex lowercased
        ];
        for (input, expected) in cases {
            assert_eq!(
                canon(input).as_str(),
                expected,
                "{input} should canonicalize to {expected}"
            );
        }
    }

    /// The `url` crate applies IDNA to the host of a special scheme only. The
    /// published contracts say so, so this pins the split: a non-ASCII host is
    /// punycoded for `http`, `https`, `ws`, `wss`, `ftp` and `file`, and
    /// percent-encoded (then lowercased by `canonicalize`) for every other
    /// scheme, `s3`, `omniverse` and `hf` included.
    #[test]
    fn non_ascii_host_is_punycoded_only_for_special_schemes() {
        let cases = [
            (
                "http://BÜCHER.example/t/",
                "http://xn--bcher-kva.example/t/",
            ),
            (
                "https://BÜCHER.example/t/",
                "https://xn--bcher-kva.example/t/",
            ),
            ("ws://BÜCHER.example/t/", "ws://xn--bcher-kva.example/t/"),
            ("wss://BÜCHER.example/t/", "wss://xn--bcher-kva.example/t/"),
            ("ftp://BÜCHER.example/t/", "ftp://xn--bcher-kva.example/t/"),
            (
                "file://BÜCHER.example/t/",
                "file://xn--bcher-kva.example/t/",
            ),
            ("s3://BÜCHER.example/t/", "s3://b%C3%9Ccher.example/t/"),
            (
                "omniverse://BÜCHER.example/t/",
                "omniverse://b%C3%9Ccher.example/t/",
            ),
            ("hf://BÜCHER.example/t/", "hf://b%C3%9Ccher.example/t/"),
        ];
        for (input, expected) in cases {
            let once = canon(input);
            assert_eq!(once.as_str(), expected, "{input}");
            assert_eq!(canon(once.as_str()), once, "{input} must be idempotent");
            // The raw-string entry point (`address::parse`) accepts the host too
            // and agrees with the bare canonical form.
            let entered = try_canonicalize_parsed(input, Url::parse(input).unwrap())
                .unwrap_or_else(|e| panic!("{input} must be accepted at entry: {e}"));
            assert_eq!(entered, once, "{input}: entry and canonical form agree");
        }
    }

    #[test]
    fn special_scheme_host_already_canonical_is_noop() {
        for spelling in ["http://server/x", "https://server/x", "file:///d/f"] {
            let url = Url::parse(spelling).unwrap();
            assert_eq!(canon(spelling), url, "{spelling} must be stable");
        }
    }

    #[test]
    fn dot_segments_are_resolved() {
        assert_eq!(
            canon("omniverse://H/a/../b/./c").as_str(),
            "omniverse://h/b/c"
        );
    }

    /// The rule this whole construction exists for: an encoded separator becomes
    /// a real one, which exposes a dot segment that was hiding behind it.
    #[test]
    fn encoded_separators_decode_and_then_resolve() {
        let cases = [
            ("s3://b/a%2Fb", "s3://b/a/b"),
            ("s3://b/a%2F..%2Fb", "s3://b/b"),
            ("s3://b/a/..%2Fb", "s3://b/b"),
            // Unreserved characters decode too, so `%70rivate` cannot hide from
            // a rule written for `private`.
            ("s3://b/%70rivate/x", "s3://b/private/x"),
            // A whole-segment encoded dot was already resolved by `Url::parse`;
            // assert it still is.
            ("s3://b/a/%2E%2E/b", "s3://b/b"),
        ];
        for (input, expected) in cases {
            assert_eq!(canon(input).as_str(), expected, "{input}");
        }
    }

    #[test]
    fn fragment_is_stripped() {
        assert_eq!(
            canon("omniverse://s/p#checkpoint").as_str(),
            "omniverse://s/p"
        );
        assert_eq!(canon("s3://b/obj#?versionId=x").as_str(), "s3://b/obj");
    }

    #[test]
    fn query_is_preserved() {
        // Query letter case, parameter order and reserved delimiters select
        // the object. RFC unreserved escapes normalize without form decoding.
        assert_eq!(
            canon("s3://b/obj?versionId=1").as_str(),
            "s3://b/obj?versionId=1"
        );
    }

    #[test]
    fn query_normalization_reserves_for_literal_percent_expansion() {
        for (query, expected) in [
            ("", ""),
            ("sig=token&discount=100%", "sig=token&discount=100%25"),
            ("sig=token&value=%2", "sig=token&value=%252"),
            ("sig=token&value=%GG", "sig=token&value=%25GG"),
            ("sig=token&value=%%%%", "sig=token&value=%25%25%25%25"),
            ("sig=token&value=%6%32", "sig=token&value=%2562"),
            (
                "sig=token&%73r=%63&path=%2f&plus=+&value=100%",
                "sig=token&sr=c&path=%2F&plus=+&value=100%25",
            ),
        ] {
            // The normalizer's test-only capacity assertion detects secret-bearing growth.
            assert_eq!(normalize_query(query), expected);
        }
    }

    #[test]
    fn trailing_slash_is_preserved_in_both_directions() {
        // `docs` and `docs/` are two objects on a flat store. Canonicalize must
        // not invent a spelling in either direction — that is the whole reason
        // node-awareness lives at the comparison sites instead of here.
        for spelling in ["s3://b/docs", "s3://b/docs/"] {
            assert_eq!(canon(spelling).as_str(), spelling);
        }
    }

    /// An empty path segment is not addressable, on any scheme.
    ///
    /// Whether a backend distinguishes `a//b` from `a/b` is not a property of
    /// the scheme — Azure decides it per connection — so the rule cannot be
    /// scoped, and the safe uniform choice is the coarse one. A key that really
    /// contains `//` joins the keys containing dot segments and literal `%2F`:
    /// unaddressable, and dropped from listings rather than mis-addressed.
    #[test]
    fn empty_segments_collapse_on_every_scheme() {
        for (spelling, expected) in [
            (
                "file:///root//private/secret",
                "file:///root/private/secret",
            ),
            (
                "file:///root///private/secret",
                "file:///root/private/secret",
            ),
            (
                "file:///root/%2Fprivate/secret",
                "file:///root/private/secret",
            ),
            ("s3://b/d//x", "s3://b/d/x"),
            ("s3://b/%2Fx", "s3://b/x"),
            ("omniverse://h/a//b", "omniverse://h/a/b"),
            (
                "azure://acct/container//blob",
                "azure://acct/container/blob",
            ),
        ] {
            assert_eq!(canon(spelling).as_str(), expected, "{spelling}");
        }
    }

    /// The trailing slash is the one separator that still carries identity —
    /// `docs` and `docs/` are two objects on a flat store, and that distinction
    /// is the distinction this whole address model exists to preserve.
    /// Collapsing runs must not touch it.
    #[test]
    fn a_single_trailing_slash_survives_the_collapse() {
        assert_eq!(canon("s3://b/docs/").as_str(), "s3://b/docs/");
        assert_eq!(canon("s3://b/docs//").as_str(), "s3://b/docs/");
        assert_ne!(canon("s3://b/docs"), canon("s3://b/docs/"));
    }

    /// Property 1 of three: **injectivity**. Idempotence is the weakest of the
    /// three and passed on every input that was losing data, so assert directly
    /// that distinct legal keys stay distinct addresses.
    #[test]
    fn distinct_keys_yield_distinct_addresses() {
        let pairs = [
            // TAB, which `set_path` strips rather than encodes.
            ("s3://b/a%09b", "s3://b/ab"),
            // A backslash, which the crate rewrites to `/` for special schemes
            // on every platform — a different file on Linux.
            (
                "file:///root/private%5Cnotes.txt",
                "file:///root/private/notes.txt",
            ),
            // Invalid UTF-8, which a `String`-based pipeline would collapse onto
            // one replacement character.
            ("s3://b/x%FF", "s3://b/x%FE"),
        ];
        for (left, right) in pairs {
            assert_ne!(canon(left), canon(right), "{left} vs {right}");
        }
    }

    /// Property 2: the **string** round trip, not value idempotence. Addresses
    /// cross the string boundary on every hop — gRPC, the plugin ABI, the Python
    /// bridge, SQLite byte-cache keys — and a construction can be stable as a
    /// value while losing a component on re-parse.
    #[test]
    fn canonical_form_survives_a_string_round_trip() {
        for spelling in [
            "s3://b/a%2F..%2Fb",
            "s3://b/dir/a%252Fb",
            "s3://b/a%25b",
            "s3://b/pub%20x",
            "s3://b/x%FF",
            "file:///root/private%5Cnotes.txt",
            "omniverse://H/a/../b#frag",
            "s3://b/obj?versionId=1",
            "s3://b/docs/",
            "file://server/share/x",
            "file://server/C%3A/data.txt",
            "file:///C%7C/notes.txt",
        ] {
            let once = canon(spelling);
            let round_tripped = canon(once.as_str());
            assert_eq!(round_tripped, once, "{spelling} degrades across a re-parse");
        }
    }

    /// The canonical sets are a superset of the `url` crate's path
    /// percent-encode set, asked of the crate rather than copied from it.
    ///
    /// `url` 2.5.9 added `^` to that set. `CANONICAL_PATH` did not have it, so
    /// `set_path` escaped a decoded `^` that the canonicalizer left raw, and
    /// every caller that requires the setter to be a no-op —
    /// `join_relative_bytes` first — refused a key containing one. Every ASCII
    /// byte is tried on a special and a non-special scheme, with and without a
    /// host, so the next byte the crate adds fails here rather than in a
    /// listing.
    #[test]
    fn the_canonical_path_set_covers_the_url_crate_path_set() {
        for base in ["s3://b/", "https://h/", "file:///", "file://srv/"] {
            let base = Url::parse(base).unwrap();
            let set = canonical_path_set(&base);
            for byte in 0u8..0x80 {
                if byte == b'/' {
                    continue;
                }
                let encoded = percent_encode(&[b'x', byte, b'y'], set).collect::<String>();
                let path = format!("/{encoded}");
                let mut url = base.clone();
                url.set_path(&path);
                assert_eq!(
                    url.path(),
                    path,
                    "set_path rewrote byte {byte:#04x} on {base}: add it to the canonical set"
                );
            }
        }
    }

    /// Property 3: nothing is left for `set_path` to rewrite.
    ///
    /// The encode sets remove the triggers for the rewrites the crate would
    /// otherwise apply, so each of these keeps naming the object it names.
    /// `CANONICAL_FILE_PATH` and `CANONICAL_FILE_SHARE_PATH` exist for the first
    /// two; the third is the one rewrite deliberately allowed through; the
    /// fourth is what each set costs where it does not apply.
    #[test]
    fn the_crate_has_nothing_left_to_rewrite() {
        // `Url::parse` keeps `C|` intact, so `set_path` is where the
        // drive-letter rewrite would fire and turn this into `/C:/notes.txt`, a
        // different Linux file. Escaped on every `file:` address, with or
        // without an authority.
        assert_eq!(
            canon("file:///C%7C/notes.txt").as_str(),
            "file:///C%7C/notes.txt"
        );

        // With an authority, the decoded `C:` would build a share naming a
        // drive letter: a local disk to `url` 2.5.8 and any reader following
        // the older URL Standard text, and refused on re-entry here.
        let unc = canon("file://server/C%3A/data.txt");
        assert_eq!(unc.host_str(), Some("server"), "the share must survive");
        assert_eq!(
            Url::parse(unc.as_str()).unwrap().host_str(),
            Some("server"),
            "and must survive a re-parse"
        );
        assert_eq!(
            try_canonicalize_parsed(unc.as_str(), Url::parse(unc.as_str()).unwrap()).unwrap(),
            unc,
            "and its canonical spelling must be accepted on re-entry"
        );

        // Without one there is no host to lose, so the drive letter is spelled
        // plainly. This is the canonical form of a Windows path — the spelling
        // `Url::from_file_path` and every other tool writes — and the reason
        // `:` is not in `CANONICAL_FILE_PATH`.
        assert_eq!(
            canon("file:///C:/data/x").as_str(),
            "file:///C:/data/x",
            "a local Windows path is canonically spelled C:, not C%3A"
        );
        assert_eq!(
            canon("file:///C%3A/data/x").as_str(),
            "file:///C:/data/x",
            "and the escaped spelling canonicalizes onto it"
        );
        assert_eq!(
            canon("file:///tmp/a:b").as_str(),
            "file:///tmp/a:b",
            "a colon anywhere else in a local path is ordinary data"
        );

        // Allowed through: `%2F` decodes to a leading separator and `file:`
        // trims it. POSIX makes `//etc/passwd` and `/etc/passwd` one file, and
        // the raw spelling `file:////etc/passwd` already collapses at parse, so
        // accepting it keeps the two spellings in agreement.
        assert_eq!(
            canon("file:///%2Fetc/passwd").as_str(),
            "file:///etc/passwd"
        );

        // Scoped to `file:`. An ordinary key keeps its colons rather than
        // being spelled `2026-08-02T10%3A00%3A00Z`.
        assert_eq!(
            canon("s3://b/2026-08-02T10:00:00Z/log").as_str(),
            "s3://b/2026-08-02T10:00:00Z/log"
        );
    }

    /// The same rejections must not swallow the raw spellings a person types.
    /// Every one of these is normalized by `Url::parse` before canonicalize sees
    /// it, and a regression here would break ordinary input while every
    /// rejection test above stayed green.
    #[test]
    fn raw_spellings_a_person_types_still_resolve() {
        // A Windows-style path, converted by `Url::parse`.
        assert_eq!(
            canon(r"file:\\server\share\x").as_str(),
            "file://server/share/x"
        );
        // Leading slashes are collapsed at parse for `file:`, so the ordinary
        // Unix spelling never reaches the postcondition.
        assert_eq!(
            canon("file:////tmp/data.csv").as_str(),
            "file:///tmp/data.csv"
        );
        // A URL wrapped across lines: the crate strips TAB/LF/CR on raw input.
        assert_eq!(canon("s3://b/a\nb").as_str(), "s3://b/ab");
    }

    /// Escaped bytes are decoded exactly once and re-escaped, so a second pass
    /// is a fixed point. Without the `%` re-escape the address would peel one
    /// layer per round trip.
    #[test]
    fn percent_signs_survive_as_data() {
        let cases = [
            ("s3://b/a%2525b", "s3://b/a%2525b"),
            ("s3://b/a%25b", "s3://b/a%25b"),
            ("s3://b/a%3Fb", "s3://b/a%3Fb"),
            ("s3://b/a%20b", "s3://b/a%20b"),
            // Control bytes come back as escapes rather than being stripped.
            ("s3://b/a%09b", "s3://b/a%09b"),
        ];
        for (input, expected) in cases {
            assert_eq!(canon(input).as_str(), expected, "{input}");
        }
    }

    #[test]
    fn is_idempotent() {
        for spelling in [
            "s3://bucket",
            "omniverse://SERVER/Obj",
            "s3://b/a%2F..%2Fb",
            "s3://b/a%2525b",
            "s3://b/x%FF",
            "s3://b/docs/",
        ] {
            let once = canon(spelling);
            let twice = canonicalize(once.clone());
            assert_eq!(once, twice, "{spelling}");
        }
    }

    /// `canonicalize` leaves this class alone rather than half-normalizing it:
    /// the path state machine never runs, so `set_path` would manufacture a
    /// separator from a decoded `%2F` and leave the traversal unresolved.
    /// `address::parse` refuses the class outright.
    #[test]
    fn authority_less_urls_are_left_untouched() {
        for spelling in ["s3:a/b", "s3:a%2F..%2Fb", "urn:example:resource"] {
            let url = Url::parse(spelling).unwrap();
            assert!(url.cannot_be_a_base(), "{spelling} must be opaque");
            assert_eq!(canonicalize(url.clone()), url, "{spelling}");
        }
    }

    #[test]
    fn dot_segments_cannot_escape_the_root() {
        // The infallible projection discards a `..` above the root, as RFC 3986
        // §5.2.4 does, so an address cannot reach outside its own authority.
        assert_eq!(canon("s3://b/..%2F..%2Fetc").as_str(), "s3://b/etc");
        assert_eq!(canon("s3://b/a%2F..%2F..%2Fb").as_str(), "s3://b/b");
        // Every entry point that can refuse does, however the climb is spelled.
        for raw in [
            "s3://b/..%2F..%2Fetc",
            "s3://b/a%2F..%2F..%2Fb",
            "s3://b/a/../../b",
            "s3://b/a/..%2F..%2Fb",
            "s3://b/a%2F%2F..%2F..%2F..%2Fb",
            "s3://b/../b",
            "s3://b/a/../..",
            "https://h/../x",
            "https://h/%2e%2e/x",
            "file:///../etc/passwd",
            "file:///C:/../x",
            "file:///C:/a/../../x",
            "file:///C:/a%2F..%2F..%2Fx",
            "opendal://fs/a%2F..%2F..%2Fsecret.txt",
        ] {
            let error = try_canonicalize_parsed(raw, Url::parse(raw).unwrap())
                .expect_err(&format!("{raw} climbs above its root"));
            assert_eq!(error.code(), crate::ErrorCode::InvalidArgument, "{raw}");
        }
        // A typed `Url` has had its raw `..` discarded by the parser; an
        // escaped one survives and is refused at `Stack` entry.
        for typed in ["s3://b/a%2F..%2F..%2Fb", "file:///C:/a%2F..%2F..%2Fx"] {
            assert_eq!(
                try_canonicalize(Url::parse(typed).unwrap())
                    .unwrap_err()
                    .code(),
                crate::ErrorCode::InvalidArgument,
                "{typed}"
            );
        }
        // Reaching the root is not climbing above it.
        for (raw, expected) in [
            ("s3://b/a/..", "s3://b/"),
            ("s3://b/a%2F..", "s3://b/"),
            ("s3://b/a/b/../../c", "s3://b/c"),
            ("file:///C:/a/..", "file:///C:/"),
            ("file:///C:/a/../x", "file:///C:/x"),
        ] {
            let canonical = try_canonicalize_parsed(raw, Url::parse(raw).unwrap())
                .unwrap_or_else(|e| panic!("{raw}: {}", e.message()));
            assert_eq!(canonical.as_str(), expected, "{raw}");
        }
    }

    /// An empty segment is a segment, as a browser reads one: `a//..` spends
    /// its `..` on the empty segment, so `a//../b` names `a/b`. `%2F` is a
    /// separator, so every spelling of that path names the same node, whether
    /// `Url::parse` resolved its dot segments (raw `/`) or `canonicalize` did
    /// (escaped `%2F`, which the parser keeps as data).
    ///
    /// The backend is handed the canonical form, which carries no dot segment
    /// and no separator run, so it opens the node this rule chose: `private//..`
    /// stays under `private/` for the authorization matcher and for the
    /// backend alike.
    #[test]
    fn an_empty_segment_before_a_dot_dot_is_a_segment() {
        for (raw, expected) in [
            ("s3://b/a//../b", "s3://b/a/b"),
            ("s3://b/a%2F%2F..%2Fb", "s3://b/a/b"),
            ("s3://b/a/%2F../b", "s3://b/a/b"),
            ("s3://b/a//..%2Fb", "s3://b/a/b"),
            ("s3://b/a%2F%2F%2F..%2Fb", "s3://b/a/b"),
            ("s3://b/a%2F%2Fb%2F%2F..%2F..%2Fc", "s3://b/a/c"),
            (
                "s3://b/root/private%2F%2F..%2Fpublic%2Fsecret.txt",
                "s3://b/root/private/public/secret.txt",
            ),
            ("https://h/a//../b", "https://h/a/b"),
            ("https://h/a%2F%2F..%2Fb", "https://h/a/b"),
            ("file:///root/a//../b", "file:///root/a/b"),
            // The trailing slash is still untouched: collapsing runs is not
            // collapsing `docs` onto `docs/`.
            ("s3://b/docs%2F%2F", "s3://b/docs/"),
        ] {
            let canonical = try_canonicalize_parsed(raw, Url::parse(raw).unwrap())
                .unwrap_or_else(|e| panic!("{raw}: {}", e.message()));
            assert_eq!(canonical.as_str(), expected, "{raw}");
            assert_eq!(
                canon(raw).as_str(),
                expected,
                "{raw}: infallible projection"
            );
        }
        assert_ne!(
            canon("s3://b/docs").as_str(),
            canon("s3://b/docs/").as_str(),
        );
    }

    /// The native-path order is the operating system's, not the address
    /// rule's: a run of separators collapses before a `..` is spent. The
    /// Windows authorization matcher relies on it after folding `\` to `/`.
    #[test]
    fn native_paths_collapse_separator_runs_before_dot_segments() {
        assert_eq!(normalize_decoded_path(b"/a//../b"), b"/b");
        assert_eq!(
            normalize_decoded_path(b"/root/private//../public/x"),
            b"/root/public/x"
        );
    }

    #[test]
    fn remove_dot_segments_matches_the_rfc_examples() {
        // RFC 3986 §5.2.4's own worked examples.
        assert_eq!(remove_dot_segments(b"/a/b/c/./../../g"), b"/a/g");
        assert_eq!(remove_dot_segments(b"/mid/content=5/../6"), b"/mid/6");
        assert_eq!(remove_dot_segments(b"/a/b/c/."), b"/a/b/c/");
        assert_eq!(remove_dot_segments(b"/.."), b"/");
        assert_eq!(remove_dot_segments(b"/"), b"/");
        assert_eq!(remove_dot_segments(b""), b"");
    }

    /// The dot-segment refusals that remain: a climb above the root, a path
    /// that would gain an authority, and a parser rewrite of the authority or
    /// the drive. Every other dot segment normalizes, including a raw `..`
    /// that `Url::parse` spends on a whole segment containing `%2F`: the path
    /// is read from the raw spelling, where `b%2Fc/..` pops only `c`.
    /// String entry reads the path from the raw spelling, so neither the
    /// parser's dot-segment pass nor its spelling of a reserved character
    /// decides the node, and every check (climb, drive under host, authority)
    /// is asked of that one reading. The canonical result re-enters at typed
    /// `Stack` entry unchanged.
    #[test]
    fn string_entry_reads_the_path_as_written() {
        let parse = |raw: &str| try_canonicalize_parsed(raw, Url::parse(raw).unwrap());
        for (raw, expected) in [
            // The parser spends a literal `..` on a segment holding `%2F`.
            ("s3://b/a/b%2Fc/../d", "s3://b/a/b/d"),
            ("s3://b/a%2Fb/../..%2Fx", "s3://b/x"),
            ("s3://b/a%2Fb/../..%2Fz", "s3://b/z"),
            // ... and keeps `+` where the raw reading pops it and keeps `%2B`.
            ("https://h/+/..%2F%2B%2Fx/../f", "https://h/%2B/f"),
            ("https://h/%2B/..%2F+%2Fx/../f", "https://h/+/f"),
            // Without an authority the raw path is just as locatable.
            ("file:/a%2Fb/../c", "file:///a/c"),
            ("broker:/a%2Fb/../c", "broker:/a/c"),
            // `%2F` separates and runs collapse: no authority appears.
            ("broker:/%2Fassets", "broker:/assets"),
            ("broker:/%2Fevil/y", "broker:/evil/y"),
            (
                "file:/work/..%2F%2Ffileserver/share/data",
                "file:///fileserver/share/data",
            ),
            // Under a host the first segment is a share directory, not a drive.
            ("file://srv/C%3A/../x", "file://srv/x"),
            ("file://srv/C%3A/..", "file://srv/"),
            // `%7C` is filename data, not a drive's pipe, in either spelling.
            ("file:/C%7C/notes.txt", "file:///C%7C/notes.txt"),
            ("file:///C%7C/notes.txt", "file:///C%7C/notes.txt"),
        ] {
            let canonical = parse(raw).unwrap_or_else(|e| panic!("{raw:?}: {}", e.message()));
            assert_eq!(canonical.as_str(), expected, "{raw:?}");
            assert_eq!(
                try_canonicalize(canonical.clone()).unwrap(),
                canonical,
                "{raw:?}: typed re-entry"
            );
            assert_eq!(parse(expected).unwrap(), canonical, "{raw:?}: idempotent");
        }
        for raw in [
            // Climbs above the root, however spelled.
            "s3://b/a/../../x",
            "s3://b/a%2Fb/../../../x",
            "s3://b/a%2F..%2F..%2Fx",
            "file:///C:/../x",
            "file:///%43:/../asset",
            // A drive letter under a host, however it is reached.
            "file://srv/C:%2Fx",
            "file://srv/C:%2Fx/../y",
            "file://srv/%43:%2Fa/../y",
            "file://srv/x%2F..%2FC:%2Fa/../y",
            // A URL parser's reading recomposes a leading `//` as a host.
            "broker:/.//evil",
            "file:/work/..//fileserver/share/data",
            // A special scheme without `//`: the parser promotes a host.
            "https:/one.example/../two.example/item",
        ] {
            let err = parse(raw).expect_err(&format!("{raw:?} must be refused"));
            assert_eq!(err.code(), crate::ErrorCode::InvalidArgument, "{raw:?}");
        }
        for raw in ["file://srv/C:%2Fx/../y", "file://srv/%43:%2Fa/../y"] {
            assert!(
                parse(raw).unwrap_err().message().contains("drive letter"),
                "{raw:?} names the drive letter"
            );
        }
    }

    /// A reference resolves to the node its absolute spelling names, and is
    /// refused where that spelling is.
    #[test]
    fn references_resolve_as_their_absolute_spelling_canonicalizes() {
        let canonical = |raw: &str| {
            try_canonicalize_parsed(raw, Url::parse(raw).unwrap()).map(|url| url.to_string())
        };
        for (base, reference, absolute) in [
            ("broker:/x", "%2Fevil/y", "broker:/%2Fevil/y"),
            ("broker:/work/", "/%2Fevil/y", "broker:/%2Fevil/y"),
            (
                "broker:/work/",
                "/work/..%2F%2Farchive/item",
                "broker:/work/..%2F%2Farchive/item",
            ),
            (
                "s3://bucket/scenes/",
                "%2e/../asset",
                "s3://bucket/scenes/%2e/../asset",
            ),
            (
                "s3://bucket/dir%2Fstage.usd",
                "child.usd",
                "s3://bucket/dir/child.usd",
            ),
            ("file://srv/C%3A/", "..", "file://srv/C%3A/.."),
            (
                "file:///C:/work/",
                "/%43:/../asset",
                "file:///%43:/../asset",
            ),
            (
                "file:///C:/work/",
                "/%43:%2F../asset",
                "file:///%43:%2F../asset",
            ),
            ("file:///C:/work/", "../../x", "file:///C:/work/../../x"),
            (
                "s3://bucket/a/b.usd",
                "../../../../c.usd",
                "s3://bucket/a/../../../c.usd",
            ),
            ("file:/work/", "..//srv/x", "file:/work/..//srv/x"),
            // The caller's text decodes once: a stray `%` never joins a
            // decoded byte into a new escape.
            ("s3://bucket/dir/", "%4%31", "s3://bucket/dir/%4%31"),
            (
                "s3://bucket/dir/",
                "a%2%46..%2%46secret",
                "s3://bucket/dir/a%2%46..%2%46secret",
            ),
            (
                "s3://bucket/dir/",
                "%%2F..%2Fx",
                "s3://bucket/dir/%%2F..%2Fx",
            ),
            ("https://h/dir/", "%2%46%2B", "https://h/dir/%2%46%2B"),
        ] {
            let resolved = resolve_rfc3986_reference(base, reference)
                .and_then(|resolved| canonical(&resolved));
            let direct = canonical(absolute);
            match (&resolved, &direct) {
                (Ok(resolved), Ok(direct)) => {
                    assert_eq!(resolved, direct, "{base} + {reference} vs {absolute}");
                }
                (Err(_), Err(_)) => {}
                _ => panic!(
                    "{base} + {reference} gave {:?}, {absolute} gave {:?}",
                    resolved.as_ref().map_err(crate::Error::message),
                    direct.as_ref().map_err(crate::Error::message)
                ),
            }
        }
        assert_eq!(
            resolve_rfc3986_reference("broker:/x", "%2Fevil/y").unwrap(),
            "broker:/evil/y",
            "no host the inputs did not supply"
        );
        for (reference, canonical_address) in [
            ("%4%31", "s3://bucket/dir/%2541"),
            ("a%2%46..%2%46secret", "s3://bucket/dir/a%252F..%252Fsecret"),
        ] {
            let resolved = resolve_rfc3986_reference("s3://bucket/dir/", reference).unwrap();
            assert_eq!(
                canonical(&resolved).unwrap(),
                canonical_address,
                "{reference}"
            );
        }
    }

    #[test]
    fn try_canonicalize_refuses_only_what_cannot_name_one_node() {
        for raw in [
            "file:///C:/../asset",
            "file:///C:/..",
            "file:///C:/a/../..",
            "file://C:",
            "file://C:/reports/item",
            "file://C|/x",
            "file://srv/C:",
            "file://srv/C:/x",
            "file://srv/C|/x",
            "file://srv/%43:",
            "file://srv/%43:/x",
            "file://srv/%43|/x",
            "file:/work/..//fileserver/share/data",
            "file:/.//srv/x",
            "broker:/a/..//b/c",
            "https:example.com/a//../b",
            "https:/one.example/../two.example/item",
            "https:/mirror.example//../asset",
        ] {
            let parsed = Url::parse(raw).unwrap();
            let err = try_canonicalize_parsed(raw, parsed)
                .expect_err(&format!("{raw} must be refused by try_canonicalize_parsed"));
            assert_eq!(err.code(), crate::ErrorCode::InvalidArgument, "{raw}");
        }

        for (raw, expected) in [
            ("s3://b/a//../b", "s3://b/a/b"),
            ("s3://b/a%2F..%2Fb", "s3://b/b"),
            ("s3://b/a/..%2Fb", "s3://b/b"),
            ("s3://b/a/b%2Fc/../d", "s3://b/a/b/d"),
            ("s3://b/a%2F%2F/../d", "s3://b/a/d"),
            ("https://h/%2B%2Fx/../+//../f", "https://h/%2B/+/f"),
            ("s3://b/a%2F%2F..%2Fb", "s3://b/a/b"),
            (
                "s3://b/root/private//../public/x",
                "s3://b/root/private/public/x",
            ),
            (
                "s3://b/root/private%2F%2F..%2Fpublic/x",
                "s3://b/root/private/public/x",
            ),
            ("s3://bucket/scenes/%2e/../asset", "s3://bucket/asset"),
            ("omniverse://server/a//../b", "omniverse://server/a/b"),
            ("omniverse://server/a%2F..%2Fb", "omniverse://server/b"),
            ("file:///root/a//../b", "file:///root/a/b"),
            ("file:///root/a%2F..%2Fb", "file:///root/b"),
            ("https://example.com/a//../b", "https://example.com/a/b"),
            ("https://example.com/a%2F..%2Fb", "https://example.com/b"),
            (
                "https://cdn.example.com/scenes/%2e/../asset",
                "https://cdn.example.com/asset",
            ),
            (
                "hf://datasets/org/repo/main/a//../b",
                "hf://datasets/org/repo/main/a/b",
            ),
            (
                "hf://datasets/org/repo/main/a%2F..%2Fb",
                "hf://datasets/org/repo/main/b",
            ),
            ("omniverse://server//path", "omniverse://server/path"),
            ("s3://b/a%2Fb", "s3://b/a/b"),
            ("s3://b/a/../b", "s3://b/b"),
            ("s3://b/a/%2E%2E/b", "s3://b/b"),
            ("s3://bucket/a/b/%2e%2e/c/%2e/d", "s3://bucket/a/c/d"),
            ("s3://b/a//./b", "s3://b/a/b"),
            ("s3://b/a/%252e%252e/b", "s3://b/a/%252e%252e/b"),
            ("file:C|/x", "file:///C:/x"),
            ("file:/C|/x", "file:///C:/x"),
            (r"file:\C|\x", "file:///C:/x"),
            ("file://localhost/C|/x", "file:///C%7C/x"),
            ("file:///C|/x", "file:///C%7C/x"),
            ("file:///tmp/report #preview", "file:///tmp/report%20"),
            ("file://srv/%43%3A/x", "file://srv/C%3A/x"),
            ("broker:/x", "broker:/x"),
        ] {
            let parsed = Url::parse(raw).unwrap();
            let canonical = try_canonicalize_parsed(raw, parsed).unwrap();
            assert_eq!(canonical.as_str(), expected, "{raw}");
        }
    }

    #[test]
    fn typed_file_shares_refuse_authority_loss_under_rfc_normalization() {
        for raw in [
            "file://srv/%43:/x",
            "file://srv/%43|/x",
            "s3:a/b",
            "s3:a%2F..%2Fb",
        ] {
            let url = Url::parse(raw).unwrap();
            assert!(!canonicalize_preserves_node(&url), "{raw}");
            assert_eq!(
                try_canonicalize(url).unwrap_err().code(),
                crate::ErrorCode::InvalidArgument,
                "{raw}"
            );
        }
    }

    #[test]
    fn malformed_component_escapes_are_refused_at_both_boundaries() {
        for raw in [
            "s3://%6%32ucket/key",
            "s3://%6%31/key",
            "s3://%%36%32/key",
            "s3://%/key",
            "s3://%zz/key",
            "s3://u@%6%32ucket/key",
            "s3://%6%32@bucket/key",
            "s3://user:%6%31@bucket/key",
            "s3://bucket/key?revision=%6%32",
            "s3://bucket/key?x=%",
        ] {
            let parsed = Url::parse(raw).unwrap();
            assert_eq!(
                try_canonicalize(parsed.clone()).unwrap_err().code(),
                crate::ErrorCode::InvalidArgument,
                "{raw}"
            );
            assert_eq!(
                try_canonicalize_parsed(raw, parsed.clone())
                    .unwrap_err()
                    .code(),
                crate::ErrorCode::InvalidArgument,
                "{raw}"
            );
            assert!(!canonicalize_preserves_node(&parsed), "{raw}");
            // Even the infallible comparison projection is a fixed point.
            let projected = canonicalize(parsed);
            assert_eq!(canonicalize(projected.clone()), projected, "{raw}");
        }
    }

    #[test]
    fn component_normalization_preserves_reserved_bytes_and_letter_case() {
        for (raw, expected) in [
            ("s3://%62ucket/Key", "s3://bucket/Key"),
            ("s3://%2fbucket/key", "s3://%2Fbucket/key"),
            ("s3://%25%36%32/key", "s3://%2562/key"),
            (
                "https://%41lice:p%61ss%2f@example.com/item?revision=%41",
                "https://Alice:pass%2F@example.com/item?revision=A",
            ),
            (
                "s3://%41lice@bucket/key?x%7e=%7a%2f%2B+&v=%3d",
                "s3://Alice@bucket/key?x~=z%2F%2B+&v=%3D",
            ),
        ] {
            let direct = try_canonicalize_parsed(raw, Url::parse(raw).unwrap()).unwrap();
            assert_eq!(direct.as_str(), expected, "{raw}");
            let twice = try_canonicalize(direct.clone()).unwrap();
            assert_eq!(twice.host_str(), direct.host_str(), "{raw}");
            assert_eq!(twice, direct, "{raw}");
            assert_eq!(
                try_canonicalize_parsed(expected, Url::parse(expected).unwrap()).unwrap(),
                direct,
                "{raw}"
            );
        }
    }

    #[test]
    fn whitespace_cleanup_preserves_authority_checks() {
        for raw in [
            "s3://bucket/x\n",
            " s3://bucket/x",
            "s3://bu\tcket/x",
            "\0s3://bucket/x\r\n",
            "https://bucket/x\n",
            " file:///tmp/x\n",
        ] {
            let parsed = Url::parse(raw).unwrap();
            let cleaned = clean_url_parser_input(raw, parsed.scheme());
            assert_eq!(
                try_canonicalize_parsed(raw, parsed).unwrap(),
                try_canonicalize_parsed(&cleaned, Url::parse(&cleaned).unwrap()).unwrap(),
                "{raw:?}"
            );
        }
        for raw in [
            " file:\\\\server\\C:\\data\\\n",
            "file:/\t/server/C:/data/",
            "\thttps:/\\evil.example/x\n",
        ] {
            let parsed = Url::parse(raw).unwrap();
            assert!(try_canonicalize_parsed(raw, parsed).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn reserved_host_escapes_are_not_rewritten_at_string_boundaries() {
        let raw = "https://a%2Bb.example/x";
        let parsed = Url::parse(raw).unwrap();
        assert!(!parsing_preserves_node(raw));
        assert!(parsing_preserves_node(parsed.as_str()));
        assert_eq!(
            try_canonicalize_parsed(raw, parsed).unwrap_err().code(),
            crate::ErrorCode::InvalidArgument
        );
        assert!(parsing_preserves_node("https://user:p%2B@host/x"));
        assert!(parsing_preserves_node("s3://a%2Bb/x"));
    }

    #[test]
    fn authorityless_file_paths_check_the_written_path() {
        for (raw, expected) in [
            ("file:/work/..///tmp/item", "file:///tmp/item"),
            ("file:.//dir/../asset", "file:///asset"),
            ("file:work/../asset", "file:///asset"),
        ] {
            assert_eq!(
                try_canonicalize_parsed(raw, Url::parse(raw).unwrap())
                    .unwrap()
                    .as_str(),
                expected,
                "{raw}"
            );
        }
        for raw in [
            "file:/work/..//fileserver/share",
            "file:/.//srv/x",
            "broker:/a/..//b/c",
        ] {
            assert!(
                try_canonicalize_parsed(raw, Url::parse(raw).unwrap()).is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn rfc3986_oracle_normalizes_all_components() {
        assert_eq!(
            rfc3986_normalize_url_str(
                "S3://%41lice:p%61ss%2f@%42ucket/a/%7e?revision=%41&v=%2f+#%62"
            ),
            "s3://Alice:pass%2F@bucket/a/~?revision=A&v=%2F+#b"
        );
    }

    /// Pure RFC 3986 §6.2.2 syntax-based normalization of a URL string:
    /// lowercase scheme and host, decode unreserved percent-encoded octets
    /// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`), uppercase remaining `%XX` hex
    /// digits, and remove dot segments per §5.2.4 without collapsing `//` or
    /// decoding `%2F`.
    fn rfc3986_normalize_url_str(raw: &str) -> String {
        let (scheme, rest) = raw.split_once(':').expect("scheme:");
        let (before_frag, frag) = match rest.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (rest, None),
        };
        let (hier_part, query) = match before_frag.split_once('?') {
            Some((ap, q)) => (ap, Some(q)),
            None => (before_frag, None),
        };
        let (authority, path) = if let Some(after_slashes) = hier_part.strip_prefix("//") {
            match after_slashes.find('/') {
                Some(idx) => (Some(&after_slashes[..idx]), &after_slashes[idx..]),
                None => (Some(after_slashes), ""),
            }
        } else {
            (None, hier_part)
        };
        let normalize_pct = |input: &str| -> Vec<u8> {
            let bytes = input.as_bytes();
            let mut out = Vec::with_capacity(bytes.len());
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%'
                    && i + 2 < bytes.len()
                    && bytes[i + 1].is_ascii_hexdigit()
                    && bytes[i + 2].is_ascii_hexdigit()
                {
                    let hi = match bytes[i + 1] {
                        b'0'..=b'9' => bytes[i + 1] - b'0',
                        b'a'..=b'f' => bytes[i + 1] - b'a' + 10,
                        b'A'..=b'F' => bytes[i + 1] - b'A' + 10,
                        _ => unreachable!(),
                    };
                    let lo = match bytes[i + 2] {
                        b'0'..=b'9' => bytes[i + 2] - b'0',
                        b'a'..=b'f' => bytes[i + 2] - b'a' + 10,
                        b'A'..=b'F' => bytes[i + 2] - b'A' + 10,
                        _ => unreachable!(),
                    };
                    let decoded = (hi << 4) | lo;
                    if decoded.is_ascii_alphanumeric()
                        || matches!(decoded, b'-' | b'.' | b'_' | b'~')
                    {
                        out.push(decoded);
                    } else {
                        out.push(b'%');
                        out.push(bytes[i + 1].to_ascii_uppercase());
                        out.push(bytes[i + 2].to_ascii_uppercase());
                    }
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            out
        };
        let norm_path_bytes = remove_dot_segments(&normalize_pct(path));
        let norm_path = String::from_utf8(norm_path_bytes).expect("ASCII URL path");
        let mut out = match authority {
            Some(auth) => {
                let norm_auth = match auth.rfind('@') {
                    Some(at) => {
                        let userinfo =
                            String::from_utf8(normalize_pct(&auth[..at])).expect("UTF-8 userinfo");
                        let host_port = String::from_utf8(normalize_pct(&auth[at + 1..]))
                            .expect("ASCII authority")
                            .to_ascii_lowercase();
                        let host_port = String::from_utf8(normalize_pct(&host_port)).unwrap();
                        format!("{userinfo}@{host_port}")
                    }
                    None => {
                        let lowered = String::from_utf8(normalize_pct(auth))
                            .expect("ASCII authority")
                            .to_ascii_lowercase();
                        String::from_utf8(normalize_pct(&lowered)).unwrap()
                    }
                };
                format!("{}://{norm_auth}{norm_path}", scheme.to_ascii_lowercase())
            }
            None => format!("{}:{norm_path}", scheme.to_ascii_lowercase()),
        };
        if let Some(q) = query {
            out.push('?');
            out.push_str(&String::from_utf8(normalize_pct(q)).unwrap());
        }
        if let Some(f) = frag {
            out.push('#');
            out.push_str(&String::from_utf8(normalize_pct(f)).unwrap());
        }
        out
    }

    /// Property test: every accepted address is a fixed point on re-entry, and
    /// where the raw path spells no `/` as an escape, RFC 3986 normalization
    /// (or §5.2 resolution) followed by ovstorage's canonicalization equals
    /// ovstorage's canonicalization alone.
    ///
    /// An escaped `/` is where the models part on purpose: RFC 3986 keeps
    /// `%2F` opaque, while the address rule decodes it to a separator before
    /// removing dot segments. The shared vectors pin those rows.
    #[test]
    fn rfc3986_normalization_followed_by_canonicalization_equals_canonicalization_alone() {
        let prefixes = [
            "s3://Bucket",
            "s3://%62ucket",
            "s3://%2fbucket",
            "s3://%6%32ucket",
            "s3://%6%31",
            "s3://%41lice@bucket",
            "s3://%41lice:p%61ss%2f@bucket",
            "https://%41lice@Example.COM",
            "https://%65xample.com",
            "https://a%2Bb.example",
            "omniverse://SERVER",
            "broker:",
            "broker:/.",
            "https://Example.COM",
            "https:/Example.COM",
            "file:",
            "file:/.",
            "file:.",
            "file:work",
            "file://",
            "file:///C:",
            "file://C:",
            "file:/C:",
            "file://srv",
            "hf://datasets",
        ];
        let segments = [
            "a",
            "b",
            "C:",
            "C|",
            "%43:",
            "%43|",
            "%43%3A",
            "",
            ".",
            "..",
            "%2e",
            "%2e/..",
            "%2E%2e",
            "a%2Fb",
            "a%2F..%2Fb",
            "..%2Fb",
            "a%2F.",
            "%70rivate",
            "a%252eb",
            "a%252Fb",
            "x%20y",
        ];
        let suffixes = [
            "",
            "/",
            "?v=1",
            "/?revision=main#frag",
            "#section",
            "?revision=%41",
            "?x%7e=%7a%2f%2B+&v=%3d",
            "?v=%6%32",
        ];

        let mut accepted_count = 0usize;
        let mut refused_count = 0usize;

        for prefix in prefixes {
            for s1 in segments {
                for s2 in segments {
                    for s3 in ["b", "..", "", "%2e%2e", "c%2Fd", "C:", "C|"] {
                        for suffix in suffixes {
                            let raw = format!("{prefix}/{s1}/{s2}/{s3}{suffix}");
                            let Ok(parsed) = Url::parse(&raw) else {
                                continue;
                            };
                            match try_canonicalize_parsed(&raw, parsed) {
                                Ok(direct) => {
                                    accepted_count += 1;
                                    let reparsed = try_canonicalize_parsed(
                                        direct.as_str(),
                                        Url::parse(direct.as_str()).unwrap(),
                                    )
                                    .unwrap_or_else(|e| {
                                        panic!(
                                            "accepted {raw:?} was refused on re-parse of {direct}: {}",
                                            e.message()
                                        )
                                    });
                                    assert_eq!(
                                        reparsed.host_str(),
                                        direct.host_str(),
                                        "accepted host changed on re-entry for {raw:?}"
                                    );
                                    assert_eq!(
                                        reparsed, direct,
                                        "canonicalization is not idempotent for {raw:?}"
                                    );
                                    // RFC 3986 keeps `%2F` opaque where the rule reads a
                                    // separator, so only paths without one can match
                                    // RFC 3986 normalization exactly. Reference
                                    // resolution follows the rule and is compared on
                                    // every path.
                                    let path = format!("{s1}/{s2}/{s3}").to_ascii_lowercase();
                                    if !path.contains("%2f") {
                                        let rfc3986 = rfc3986_normalize_url_str(&raw);
                                        let rfc3986_parsed = Url::parse(&rfc3986).unwrap_or_else(|e| {
                                            panic!("RFC 3986 normalized {rfc3986:?} (from {raw:?}) failed Url::parse: {e}")
                                        });
                                        let composed = try_canonicalize_parsed(&rfc3986, rfc3986_parsed)
                                            .unwrap_or_else(|e| {
                                                panic!(
                                                    "accepted {raw:?} (direct {direct}) was refused after RFC 3986 normalization {rfc3986:?}: {}",
                                                    e.message()
                                                )
                                            });
                                        assert_eq!(
                                            composed, direct,
                                            "RFC 3986 normalization + canonicalization disagreed with canonicalization alone for {raw:?} (rfc3986={rfc3986:?})"
                                        );
                                    }
                                    let rfc52 =
                                        resolve_rfc3986_reference("s3://base/", &raw).unwrap();
                                    let rfc52_parsed = Url::parse(&rfc52).unwrap_or_else(|e| {
                                        panic!("RFC 3986 §5.2 resolved {rfc52:?} (from {raw:?}) failed Url::parse: {e}")
                                    });
                                    let rfc52_composed = try_canonicalize_parsed(&rfc52, rfc52_parsed)
                                        .unwrap_or_else(|e| {
                                            panic!(
                                                "accepted {raw:?} (direct {direct}) was refused after RFC 3986 §5.2 resolution {rfc52:?}: {}",
                                                e.message()
                                            )
                                        });
                                    assert_eq!(
                                        rfc52_composed, direct,
                                        "RFC 3986 §5.2 resolution + canonicalization disagreed with canonicalization alone for {raw:?} (rfc52={rfc52:?})"
                                    );
                                }
                                Err(err) => {
                                    assert_eq!(err.code(), crate::ErrorCode::InvalidArgument);
                                    refused_count += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        assert!(
            accepted_count > 1000,
            "accepted corpus too small: {accepted_count}"
        );
        assert!(
            refused_count > 100,
            "refused corpus too small: {refused_count}"
        );
    }

    #[test]
    fn rfc3986_section_5_4_examples() {
        let base = "http://a/b/c/d;p?q";
        for (reference, expected) in [
            ("g:h", "g:h"),
            ("g", "http://a/b/c/g"),
            ("./g", "http://a/b/c/g"),
            ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"),
            ("//g", "http://g"),
            ("?y", "http://a/b/c/d;p?y"),
            ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q#s"),
            ("g#s", "http://a/b/c/g#s"),
            ("g?y#s", "http://a/b/c/g?y#s"),
            (";x", "http://a/b/c/;x"),
            ("g;x", "http://a/b/c/g;x"),
            ("g;x?y#s", "http://a/b/c/g;x?y#s"),
            ("", "http://a/b/c/d;p?q"),
            (".", "http://a/b/c/"),
            ("./", "http://a/b/c/"),
            ("..", "http://a/b/"),
            ("../", "http://a/b/"),
            ("../g", "http://a/b/g"),
            ("../..", "http://a/"),
            ("../../", "http://a/"),
            ("../../g", "http://a/g"),
            ("/./g", "http://a/g"),
            ("g.", "http://a/b/c/g."),
            (".g", "http://a/b/c/.g"),
            ("g..", "http://a/b/c/g.."),
            ("..g", "http://a/b/c/..g"),
            ("./../g", "http://a/b/g"),
            ("./g/.", "http://a/b/c/g/"),
            ("g/./h", "http://a/b/c/g/h"),
            ("g/../h", "http://a/b/c/h"),
            ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
            ("g;x=1/../y", "http://a/b/c/y"),
            ("g?y/./x", "http://a/b/c/g?y/./x"),
            ("g?y/../x", "http://a/b/c/g?y/../x"),
            ("g#s/./x", "http://a/b/c/g#s/./x"),
            ("g#s/../x", "http://a/b/c/g#s/../x"),
            ("http:g", "http:g"),
            ("s3://other/a/../b", "s3://other/b"),
        ] {
            assert_eq!(
                resolve_rfc3986_reference(base, reference).unwrap(),
                expected,
                "{reference:?}"
            );
        }
        // §5.4.2's abnormal examples clamp a `..` above the root; the address
        // rule refuses that climb, as it does in an absolute address.
        for reference in ["../../../g", "../../../../g", "/../g"] {
            assert_eq!(
                resolve_rfc3986_reference(base, reference)
                    .unwrap_err()
                    .code(),
                crate::ErrorCode::InvalidArgument,
                "{reference:?}"
            );
        }
    }

    #[test]
    fn shared_address_test_vectors() {
        let root: serde_json::Value =
            serde_json::from_str(include_str!("../../../test-vectors/addresses.json"))
                .expect("test-vectors/addresses.json must be valid JSON");
        assert_eq!(root["schema_version"].as_u64(), Some(1));

        for entry in root["resolve"].as_array().expect("resolve array") {
            let id = entry["id"].as_str().unwrap();
            let base_raw = entry["base"].as_str().unwrap();
            let reference = entry["reference"].as_str().unwrap();
            if let Some(reason) = entry["refused"].as_str() {
                assert!(
                    matches!(reason, "escapes_root" | "contradicts_rfc3986"),
                    "{id}: unexpected reason {reason:?}"
                );
                let err = resolve_rfc3986_reference(base_raw, reference)
                    .expect_err(&format!("{id}: resolution must be refused"));
                assert_eq!(err.code(), crate::ErrorCode::InvalidArgument, "{id}");
                continue;
            }
            let expected = entry["resolved"].as_str().unwrap();

            let resolved = resolve_rfc3986_reference(base_raw, reference).unwrap();
            assert_eq!(resolved, expected, "{id}: RFC 3986 §5.2 resolution");
            let canonical =
                try_canonicalize_parsed(&resolved, Url::parse(&resolved).unwrap()).unwrap();
            let expected_canonical = entry["canonical"]
                .as_str()
                .unwrap_or_else(|| expected.split('#').next().unwrap());
            assert_eq!(canonical.as_str(), expected_canonical, "{id}: canonicalize");
        }

        for entry in root["canonicalize"].as_array().expect("canonicalize array") {
            let id = entry["id"].as_str().unwrap();
            let raw = entry["address"].as_str().unwrap();
            let expected = entry["canonical"].as_str().unwrap();

            let parsed = Url::parse(raw).unwrap();
            let canonical = try_canonicalize_parsed(raw, parsed).unwrap();
            assert_eq!(canonical.as_str(), expected, "{id}");
        }

        for entry in root["refused"].as_array().expect("refused array") {
            let id = entry["id"].as_str().unwrap();
            let raw = entry["address"].as_str().unwrap();
            let reason = entry["reason"].as_str().unwrap();
            if matches!(reason, "contradicts_rfc3986" | "escapes_root") {
                let parsed = Url::parse(raw).unwrap();
                let err = try_canonicalize_parsed(raw, parsed)
                    .expect_err(&format!("{id}: {raw:?} must be refused"));
                assert_eq!(err.code(), crate::ErrorCode::InvalidArgument, "{id}");
            }
        }
    }
}
