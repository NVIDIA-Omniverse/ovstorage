// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use clap::ValueEnum;
use futures::StreamExt;
use ovstorage::ext::LayerExt;
use ovstorage::{
    AccessOps, BodyStream, ByteRange, CancellationToken, ChangeEvent, ChangeKind, EMPTY_LAYER_KIND,
    Error, ErrorCode, IfDestExists, ObjectInfo, ReadOptions, Stack, StackSpec, Url, address,
};

/// Output format for `list` and `list-versions`. Defaults to `human`
/// (one address per line, current behavior); `table` renders aligned
/// columns suitable for `column -t` consumers.
#[derive(Copy, Clone, Debug, Default, ValueEnum)]
pub(crate) enum OutputFormat {
    #[default]
    Human,
    Table,
}

/// Probe beyond a collection bound so partial output cannot report success.
pub(crate) async fn ensure_listing_complete(
    stream: &mut ovstorage::ListStream,
    limit: u32,
) -> ovstorage::Result<()> {
    if let Some(item) = stream.next().await {
        item?;
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "listing truncated at --max-results={limit}; increase the limit or omit it for incremental human output"
            ),
        ));
    }
    Ok(())
}

/// Whether `spec` is the host's unconfigured `EmptyLayer` fallback.
///
/// Match the root layer's kind, not its name: a configured graph may
/// legitimately name a real-kind root layer `empty`.
pub(crate) fn stack_is_unconfigured(spec: &StackSpec) -> bool {
    spec.layers
        .iter()
        .find(|layer| layer.name == spec.root)
        .is_some_and(|layer| layer.kind == EMPTY_LAYER_KIND)
}

pub(crate) async fn stream_read_to_writer<W: Write>(
    stack: &Arc<Stack>,
    addr: Url,
    opts: ReadOptions,
    out: &mut W,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let (mut stream, _) = stack.read_stream(addr, opts, Some(cancel.clone())).await?;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        out.write_all(&bytes).map_err(io_error)?;
    }
    out.flush().map_err(io_error)
}

pub(crate) async fn stream_read_to_path(
    stack: &Arc<Stack>,
    addr: Url,
    opts: ReadOptions,
    path: &Path,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let file = std::fs::File::create(path).map_err(io_error)?;
    let mut writer = std::io::BufWriter::new(file);
    stream_read_to_writer(stack, addr, opts, &mut writer, cancel).await
}

/// Stream stdin chunk-by-chunk into `Body::Stream`. Buffering all of stdin
/// here would defeat the streaming-write contract on the public gateway —
/// the project's "streaming writes must be true-streaming" rule forbids it
/// explicitly.
pub(crate) fn stdin_body_stream() -> BodyStream {
    const CHUNK: usize = 64 * 1024;
    let mut stdin = std::io::stdin();
    let iter = std::iter::from_fn(move || {
        let mut buf = vec![0u8; CHUNK];
        match stdin.read(&mut buf) {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some(Ok(buf))
            }
            Err(err) => Some(Err(io_error(err))),
        }
    });
    BodyStream::from_iter(iter)
}

pub(crate) fn print_info(info: &ObjectInfo) {
    print!("{}", format_info(info));
}

fn format_info(info: &ObjectInfo) -> String {
    use std::fmt::Write as _;

    let mut out = format!("address={}\n", info.address);
    if let Some(pin) = &info.versioned_address {
        writeln!(out, "versioned_address={pin}").unwrap();
    }
    // Opaque backend tokens stay verbatim except for line-breaking/control characters.
    if let Some(etag) = &info.etag {
        writeln!(out, "etag={}", line_token(etag)).unwrap();
    }
    if let Some(version) = &info.version {
        writeln!(out, "version={}", line_token(version)).unwrap();
    }
    if let Some(size) = info.size {
        writeln!(out, "size={size}").unwrap();
    }
    if let Some(mtime) = info.mtime
        && let Ok(duration) = mtime.duration_since(std::time::UNIX_EPOCH)
    {
        writeln!(out, "mtime_unix_nanos={}", duration.as_nanos()).unwrap();
    }
    if let Some(metadata) = &info.user_metadata {
        for (key, value) in metadata {
            // Escape writer-controlled metadata so it cannot forge key=value lines.
            writeln!(
                out,
                "user_metadata.{}=\"{}\"",
                json_escape(key),
                json_escape(value)
            )
            .unwrap();
        }
    }
    out
}

fn line_token(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    for ch in token.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) fn print_info_json(info: &ObjectInfo) {
    println!("{}", format_info_json(info));
}

fn format_info_json(info: &ObjectInfo) -> String {
    #[derive(serde::Serialize)]
    struct Info<'a> {
        address: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        versioned_address: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        etag: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mtime_unix_nanos: Option<u128>,
        #[serde(skip_serializing_if = "Option::is_none")]
        user_metadata: Option<&'a ovstorage::UserMetadata>,
    }
    serde_json::to_string(&Info {
        address: info.address.as_str(),
        versioned_address: info.versioned_address.as_ref().map(Url::as_str),
        etag: info.etag.as_deref(),
        version: info.version.as_deref(),
        size: info.size,
        mtime_unix_nanos: info.mtime.and_then(|mtime| {
            mtime
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|duration| duration.as_nanos())
        }),
        user_metadata: info.user_metadata.as_ref(),
    })
    .expect("object metadata serializes as JSON")
}

pub(crate) fn print_change_event(event: &ChangeEvent) -> ovstorage::Result<()> {
    match event {
        ChangeEvent::Opened => {
            println!("{{\"type\":\"opened\"}}");
        }
        ChangeEvent::Object {
            address,
            kind,
            etag,
            version,
            size,
            mtime,
            ..
        } => {
            print!(
                "{{\"type\":\"object\",\"address\":\"{}\",\"kind\":\"{}\"",
                json_escape(address.as_str()),
                change_kind_name(*kind),
            );
            if let Some(etag) = etag {
                print!(",\"etag\":\"{}\"", json_escape(etag));
            }
            if let Some(version) = version {
                print!(",\"version\":\"{}\"", json_escape(version));
            }
            if let Some(size) = size {
                print!(",\"size\":{size}");
            }
            if let Some(mtime) = mtime
                && let Ok(duration) = mtime.duration_since(std::time::UNIX_EPOCH)
            {
                print!(",\"mtime_unix_nanos\":{}", duration.as_nanos());
            }
            println!("}}");
        }
        ChangeEvent::Lapsed { since } => {
            print!("{{\"type\":\"lapsed\"");
            if let Some(since) = since
                && let Ok(duration) = since.duration_since(std::time::UNIX_EPOCH)
            {
                print!(",\"since_unix_nanos\":{}", duration.as_nanos());
            }
            println!("}}");
        }
    }
    crate::output::stdout().flush().map_err(io_error)
}

pub(crate) fn change_kind_name(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Created => "created",
        ChangeKind::Modified => "modified",
        ChangeKind::Deleted => "deleted",
        ChangeKind::MetadataChanged => "metadata_changed",
    }
}

pub(crate) fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

/// Resolve an address from a user input. If the input is a fully-qualified URL
/// (`scheme://...` or `scheme:opaque`), parse it as-is. Otherwise treat it as
/// a relative URL and join it onto the current directory using RFC 3986
/// §5.2 resolution before canonicalizing the absolute result.
///
/// Refuse same-scheme spellings when absolute parsing and joining disagree
/// (`https:/host/item`, `file:sub/x`). The caller can write `scheme://` for an
/// absolute address or drop the scheme for a relative reference.
pub(crate) fn resolve_address(input: &str, pwd: Option<&Url>) -> ovstorage::Result<Url> {
    let Some(pwd) = pwd else {
        return address::parse(input);
    };
    if let Ok(absolute) = Url::parse(input) {
        if absolute.scheme() == pwd.scheme()
            && let Ok(relative) = pwd.join(input)
            && relative.as_str() != absolute.as_str()
        {
            return Err(invalid(format!(
                "ambiguous same-scheme address; write '{}://' for an absolute address \
                 or drop the scheme for a relative reference",
                absolute.scheme()
            )));
        }
        return address::parse(input);
    }
    let resolved = address::parse(&address::resolve_rfc3986_reference(pwd.as_str(), input)?)?;
    let parser_reference = address::clean_url_parser_input(input, pwd.scheme());
    if parser_reference != input
        && address::parse(&address::resolve_rfc3986_reference(
            pwd.as_str(),
            &parser_reference,
        )?)? != resolved
    {
        return Err(invalid(
            "parser preprocessing contradicts RFC 3986 reference resolution",
        ));
    }
    Ok(resolved)
}

/// Ensure the address ends with a trailing slash. Required for directory-
/// shaped addresses so subsequent reference resolution treats children correctly
/// instead of treating the last segment as a sibling file.
pub(crate) fn ensure_trailing_slash(addr: Url) -> ovstorage::Result<Url> {
    if addr.as_str().ends_with('/') {
        Ok(addr)
    } else {
        address::parse(&format!("{}/", addr.as_str()))
    }
}

pub(crate) fn parse_range(value: &str) -> ovstorage::Result<ByteRange> {
    let Some((start, end)) = value.split_once('-') else {
        return Err(invalid("range must be START-END"));
    };
    Ok(ByteRange {
        start: start
            .parse()
            .map_err(|_| invalid("range start must be an integer"))?,
        end_inclusive: if end.is_empty() {
            None
        } else {
            Some(
                end.parse()
                    .map_err(|_| invalid("range end must be an integer"))?,
            )
        },
    })
}

pub(crate) fn parse_key_value(value: &str) -> ovstorage::Result<(String, String)> {
    value
        .split_once('=')
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .ok_or_else(|| invalid("expected key=value"))
}

/// Convert the optional `--if-match` / `--if-source` CLI value into the
/// SPI etag string. The SPI etag is opaque — the CLI passes the value
/// through untouched; backends encode whatever they want into the
/// string (the `file` plugin synthesizes `"size:N,mtime:T"`,
/// HTTP-derived backends use the wire `ETag` value verbatim).
pub(crate) fn parse_if_match_opt(raw: Option<&str>) -> ovstorage::Result<Option<String>> {
    Ok(raw.map(str::to_string))
}

/// Parse the `--if-dest` CLI value into [`IfDestExists`].
///
/// Accepted spellings:
/// - `overwrite` — clobber unconditionally (default when the flag is
///   omitted).
/// - `fail` — refuse if the destination exists (`AlreadyExists`).
/// - `match:<etag>` — overwrite only when the destination's current
///   etag matches `<etag>` (`PreconditionFailed` otherwise).
///
/// The colon-separated form keeps the flag scriptable from a single
/// shell argument — no JSON tagged-union wrapping the way MCP carries
/// `{"kind":"match_etag","etag":"..."}`.
pub(crate) fn parse_if_dest(raw: &str) -> ovstorage::Result<IfDestExists> {
    match raw {
        "overwrite" => Ok(IfDestExists::Overwrite),
        "fail" => Ok(IfDestExists::Fail),
        other => {
            let etag = other.strip_prefix("match:").ok_or_else(|| {
                invalid(format!(
                    "--if-dest must be 'overwrite', 'fail', or 'match:<etag>' (got {other:?})"
                ))
            })?;
            if etag.is_empty() {
                return Err(invalid(
                    "--if-dest=match: requires a non-empty etag after the colon",
                ));
            }
            Ok(IfDestExists::MatchEtag(etag.to_string()))
        }
    }
}

pub(crate) fn parse_if_dest_opt(raw: Option<&str>) -> ovstorage::Result<IfDestExists> {
    match raw {
        None => Ok(IfDestExists::Overwrite),
        Some(value) => parse_if_dest(value),
    }
}

/// Print a 2D table of strings with column widths derived from the
/// widest cell per column. Columns are tab-separated for the header
/// and space-padded for the body; downstream `column -t` handles both.
pub(crate) fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (col, cell) in row.iter().enumerate() {
            if col < widths.len() && cell.len() > widths[col] {
                widths[col] = cell.len();
            }
        }
    }
    let mut header_line = String::new();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            header_line.push_str("  ");
        }
        header_line.push_str(&format!("{:<width$}", h, width = widths[i]));
    }
    println!("{}", header_line.trim_end());
    for row in rows {
        let mut line = String::new();
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            let width = widths.get(i).copied().unwrap_or(0);
            line.push_str(&format!("{:<width$}", cell, width = width));
        }
        println!("{}", line.trim_end());
    }
}

pub(crate) fn parse_ops(value: &str) -> ovstorage::Result<AccessOps> {
    let mut ops = AccessOps::default();
    for op in value.split(',') {
        match op {
            "read" => ops.read = true,
            "write" => ops.write = true,
            "delete" => ops.delete = true,
            "update_metadata" => ops.update_metadata = true,
            other => return Err(invalid(format!("unknown access op '{other}'"))),
        }
    }
    Ok(ops)
}

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidArgument, message)
}

pub(crate) fn io_error(error: std::io::Error) -> Error {
    let code = match error.kind() {
        std::io::ErrorKind::NotFound => ErrorCode::NotFound,
        std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
        std::io::ErrorKind::BrokenPipe => ErrorCode::Cancelled,
        _ => ErrorCode::Transient,
    };
    Error::new(code, error.to_string())
}

/// Outcome of a single cancellable iterator step.
#[derive(Debug)]
pub(crate) enum Step<I, T> {
    /// The iterator yielded an event. Carries the iterator back so the
    /// caller can take the next step.
    Event(I, T),
    /// The iterator returned `None`. Carries the iterator back for
    /// any final cleanup the caller wants to do.
    Done(I),
    /// The cancellation token fired before `.next()` returned. The
    /// iterator is left inside the `spawn_blocking` task and dropped
    /// whenever its in-flight `.next()` eventually returns.
    Cancelled,
}

/// Pump one `.next()` of a synchronous iterator on a blocking thread,
/// racing the wait against a `CancellationToken`.
pub(crate) async fn next_or_cancel<I, T>(mut iter: I, token: &CancellationToken) -> Step<I, T>
where
    I: Iterator<Item = T> + Send + 'static,
    T: Send + 'static,
{
    let join = tokio::task::spawn_blocking(move || {
        let next = iter.next();
        (iter, next)
    });
    tokio::select! {
        joined = join => {
            let (iter, next) = joined.expect("blocking task panicked");
            match next {
                Some(t) => Step::Event(iter, t),
                None => Step::Done(iter),
            }
        }
        _ = token.cancelled() => Step::Cancelled,
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn listing_bound_probes_completion_and_preserves_stream_errors() {
        use super::*;

        for limit in [0, 1, 3] {
            for count in [0, 1, 3, 4] {
                let item = ObjectInfo::from((
                    Url::parse("file:///entry").unwrap(),
                    ovstorage::BackendItemInfo::default(),
                ));
                let mut stream: ovstorage::ListStream =
                    Box::pin(futures::stream::iter(vec![Ok(item); count]));
                for _ in 0..limit.min(count as u32) {
                    stream.next().await.unwrap().unwrap();
                }
                let result = ensure_listing_complete(&mut stream, limit).await;
                if count > limit as usize {
                    let error = result.unwrap_err();
                    assert_eq!(error.code(), ErrorCode::Internal);
                    assert!(error.message().contains("listing truncated"));
                    assert_eq!(stream.count().await, count - limit as usize - 1);
                } else {
                    result.unwrap();
                }
            }
        }
        let mut stream: ovstorage::ListStream = Box::pin(futures::stream::iter([Err(Error::new(
            ErrorCode::Cancelled,
            "cancelled during probe",
        ))]));
        let error = ensure_listing_complete(&mut stream, 0).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled);
    }

    use super::*;

    fn sample_info() -> ObjectInfo {
        let mut info = ObjectInfo::from((
            Url::parse("s3://bucket/key").unwrap(),
            ovstorage::BackendItemInfo::default(),
        ));
        info.versioned_address = Some(Url::parse("s3://bucket/key?versionId=v1").unwrap());
        info.etag = Some(r#""opaque:tag=with\slash""#.into());
        info.version = Some("v1".into());
        info.size = Some(42);
        info.mtime = Some(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(123));
        info.user_metadata = Some([("key".into(), "value\nnext".into())].into());
        info
    }

    #[test]
    fn info_human_output_preserves_precondition_tokens() {
        let info = sample_info();
        let output = format_info(&info);
        assert_eq!(
            output,
            concat!(
                "address=s3://bucket/key\n",
                "versioned_address=s3://bucket/key?versionId=v1\n",
                "etag=\"opaque:tag=with\\slash\"\n",
                "version=v1\n",
                "size=42\n",
                "mtime_unix_nanos=123\n",
                "user_metadata.key=\"value\\nnext\"\n",
            )
        );
        let etag = output
            .lines()
            .find_map(|line| line.strip_prefix("etag="))
            .unwrap();
        assert_eq!(parse_if_match_opt(Some(etag)).unwrap(), info.etag);
        assert_eq!(
            parse_if_dest(&format!("match:{etag}")).unwrap(),
            IfDestExists::MatchEtag(info.etag.unwrap())
        );
    }

    #[test]
    fn info_json_output_roundtrips_opaque_tokens() {
        let mut info = sample_info();
        info.etag = Some("\"opaque\\tag\"\n\r\t\u{1b}雪".into());
        info.version = Some("version\nnext".into());
        let output = format_info_json(&info);
        assert_eq!(output.lines().count(), 1);
        let json: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "address": "s3://bucket/key",
                "versioned_address": "s3://bucket/key?versionId=v1",
                "etag": info.etag,
                "version": info.version,
                "size": 42,
                "mtime_unix_nanos": 123,
                "user_metadata": {"key": "value\nnext"},
            })
        );
        let etag = json["etag"].as_str().unwrap();
        assert_eq!(parse_if_match_opt(Some(etag)).unwrap(), info.etag);
        assert_eq!(
            parse_if_dest(&format!("match:{etag}")).unwrap(),
            IfDestExists::MatchEtag(info.etag.clone().unwrap())
        );
        let human = format_info(&info);
        assert_eq!(human.lines().count(), 7);
        assert!(human.contains(r#"etag="opaque\tag"\n\r\t\u{1b}雪"#));
    }

    #[test]
    fn info_output_omits_unavailable_fields() {
        let info = ObjectInfo::from((
            Url::parse("file:///empty").unwrap(),
            ovstorage::BackendItemInfo::default(),
        ));
        assert_eq!(format_info(&info), "address=file:///empty\n");
        assert_eq!(format_info_json(&info), r#"{"address":"file:///empty"}"#);
    }

    #[test]
    fn parse_if_match_opt_passes_etag_through() {
        let etag = parse_if_match_opt(Some("\"abc\"")).unwrap().unwrap();
        assert_eq!(etag, "\"abc\"");
    }

    #[test]
    fn parse_if_match_opt_passes_through_none() {
        assert!(parse_if_match_opt(None).unwrap().is_none());
    }

    #[test]
    fn resolving_with_a_working_directory_revalidates_the_joined_address() {
        let pwd = Url::parse("file:///tmp/").unwrap();
        let error = resolve_address("s3:a/b", Some(&pwd)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn parse_if_dest_overwrite() {
        assert!(matches!(
            parse_if_dest("overwrite").unwrap(),
            IfDestExists::Overwrite
        ));
    }

    #[test]
    fn parse_if_dest_fail() {
        assert!(matches!(parse_if_dest("fail").unwrap(), IfDestExists::Fail));
    }

    #[test]
    fn parse_if_dest_match_etag() {
        match parse_if_dest("match:opaque-token").unwrap() {
            IfDestExists::MatchEtag(etag) => assert_eq!(etag, "opaque-token"),
            other => panic!("expected MatchEtag, got {other:?}"),
        }
    }

    #[test]
    fn parse_if_dest_match_requires_non_empty_etag() {
        let err = parse_if_dest("match:").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn parse_if_dest_rejects_unknown_form() {
        let err = parse_if_dest("clobber").unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn parse_if_dest_opt_defaults_to_overwrite() {
        assert!(matches!(
            parse_if_dest_opt(None).unwrap(),
            IfDestExists::Overwrite
        ));
    }

    #[test]
    fn io_error_maps_broken_pipe_to_cancelled() {
        let err = io_error(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "downstream closed",
        ));
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn next_or_cancel_returns_event_when_iterator_yields() {
        let iter = vec![10_u32, 20].into_iter();
        let token = ovstorage::CancellationToken::new();
        match next_or_cancel(iter, &token).await {
            Step::Event(rest, value) => {
                assert_eq!(value, 10);
                assert_eq!(rest.collect::<Vec<_>>(), vec![20]);
            }
            other => panic!("expected Event, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn next_or_cancel_returns_done_when_iterator_exhausted() {
        let iter = std::iter::empty::<u32>();
        let token = ovstorage::CancellationToken::new();
        match next_or_cancel(iter, &token).await {
            Step::Done(_) => {}
            other => panic!("expected Done, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn next_or_cancel_returns_cancelled_when_token_fires_before_next() {
        // Iterator that blocks until a oneshot is signaled; cancellation
        // should race ahead of the .next() call returning.
        let (tx, rx) = std::sync::mpsc::channel::<u32>();
        let iter = std::iter::from_fn(move || rx.recv().ok());
        let token = ovstorage::CancellationToken::new();
        token.cancel();
        match next_or_cancel(iter, &token).await {
            Step::Cancelled => {}
            other => panic!("expected Cancelled, got {other:?}"),
        }
        // tx never sent; sender keeps the channel alive so the blocking
        // thread can park there indefinitely. Drop it to let the leaked
        // spawn_blocking thread exit.
        drop(tx);
    }

    #[test]
    fn resolve_address_with_pwd_normalizes_dot_segments_and_refuses_the_rest() {
        let pwd = address::parse("s3://bucket/scenes/main/").unwrap();

        for (input, expected) in [
            ("s3://b/a//../b", "s3://b/a/b"),
            ("s3://b/a%2F..%2Fb", "s3://b/b"),
            ("s3://bucket/scenes/%2e/../asset", "s3://bucket/asset"),
            (
                "https://cdn.example.com/scenes/%2e/../asset",
                "https://cdn.example.com/asset",
            ),
            ("a//../b", "s3://bucket/scenes/main/a/b"),
            ("a%2F..%2Fb", "s3://bucket/scenes/main/b"),
            ("%2F/../asset", "s3://bucket/scenes/main/asset"),
            ("/a//../b", "s3://bucket/a/b"),
            // `%2F` is a separator before dot segments are removed, in the
            // reference as in an absolute address.
            ("a%2Fb/../asset", "s3://bucket/scenes/main/a/asset"),
            (
                "%2Fscenes%2Fleaf/../item",
                "s3://bucket/scenes/main/scenes/item",
            ),
        ] {
            assert_eq!(
                resolve_address(input, Some(&pwd)).unwrap().as_str(),
                expected,
                "{input}"
            );
        }

        // A climb above the root, in an absolute address or a reference.
        for refused in [
            "file:///C:/../asset",
            "s3://b/a/../../x",
            "s3://b/a%2F..%2F..%2Fx",
            "../../../x",
            "a%2F..%2F..%2F..%2F..%2Fx",
        ] {
            let err = resolve_address(refused, Some(&pwd))
                .expect_err(&format!("{refused} must be refused with pwd set"));
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{refused}");
        }

        let team_pwd = address::parse("s3://bucket/team/").unwrap();
        assert_eq!(
            resolve_address("%2Fteam%2Fleaf/../item", Some(&team_pwd))
                .unwrap()
                .as_str(),
            "s3://bucket/team/team/item"
        );

        let scenes_pwd = address::parse("s3://bucket/scenes/").unwrap();
        assert_eq!(
            resolve_address("%2Fasset", Some(&scenes_pwd))
                .unwrap()
                .as_str(),
            "s3://bucket/scenes/asset"
        );

        assert_eq!(
            resolve_address("../shared/prop.usd", Some(&pwd))
                .unwrap()
                .as_str(),
            "s3://bucket/scenes/shared/prop.usd"
        );
        assert_eq!(
            resolve_address("omniverse://SERVER//path/file.usd", Some(&pwd))
                .unwrap()
                .as_str(),
            "omniverse://server/path/file.usd"
        );
    }

    #[test]
    fn resolve_address_with_pwd_preserves_raw_reference_refusals() {
        for base in [
            "s3://bucket/scenes/",
            "https://cdn.example.com/scenes/",
            "file:///C:/scenes/",
        ] {
            let pwd = Url::parse(base).unwrap();
            assert_eq!(
                resolve_address(" /asset", Some(&pwd)).unwrap_err().code(),
                ErrorCode::InvalidArgument,
                "{base} + \" /asset\""
            );
            for reference in ["a//../asset", "a%2fb/../asset"] {
                assert_eq!(
                    resolve_address(reference, Some(&pwd)).unwrap().as_str(),
                    format!("{base}a/asset"),
                    "{base} + {reference}"
                );
            }
            assert_eq!(
                resolve_address("a%2Fb/asset", Some(&pwd)).unwrap().as_str(),
                format!("{base}a/b/asset"),
            );
        }
        for base in ["https://cdn.example.com/scenes/", "file:///C:/scenes/"] {
            let pwd = Url::parse(base).unwrap();
            for reference in [r"\asset", r"\\server\share\asset"] {
                assert_eq!(
                    resolve_address(reference, Some(&pwd)).unwrap_err().code(),
                    ErrorCode::InvalidArgument,
                    "{base} + {reference}"
                );
            }
        }
        // `%2F` is a separator, so this names the drive `C:` under a host,
        // which is refused as `file://srv/C:%2Fx` is; `C%3A` names a directory.
        let file_pwd = Url::parse("file:///C:/scenes/").unwrap();
        for input in ["//srv/C:%2Fx", "file://srv/C:%2Fx"] {
            assert_eq!(
                resolve_address(input, Some(&file_pwd)).unwrap_err().code(),
                ErrorCode::InvalidArgument,
                "{input}"
            );
        }
        assert_eq!(
            resolve_address("//srv/C%3A%2Fx", Some(&file_pwd))
                .unwrap()
                .as_str(),
            "file://srv/C%3A/x"
        );
    }

    #[test]
    fn resolve_address_with_pwd_reads_encoded_dots_as_dot_segments() {
        for (base, parent) in [
            ("s3://bucket/scenes/main/", "s3://bucket/scenes/"),
            (
                "https://cdn.example.com/scenes/main/",
                "https://cdn.example.com/scenes/",
            ),
            ("file:///C:/scenes/main/", "file:///C:/scenes/"),
        ] {
            let pwd = Url::parse(base).unwrap();
            // `%2e` is `.` and `.%2e` is `..`, as a browser reads them, so a
            // reference names the node its absolute spelling names.
            for (reference, expected) in [
                ("%2e/../asset", format!("{parent}asset")),
                ("%2E/../asset", format!("{parent}asset")),
                ("%2e/asset", format!("{base}asset")),
                (".%2e/asset", format!("{parent}asset")),
                ("%2e%2e/asset", format!("{parent}asset")),
            ] {
                assert_eq!(
                    resolve_address(reference, Some(&pwd)).unwrap().as_str(),
                    expected,
                    "{base} + {reference}"
                );
                assert_eq!(
                    resolve_address(&format!("{base}{reference}"), Some(&pwd))
                        .unwrap()
                        .as_str(),
                    expected,
                    "{base}{reference} as an absolute address"
                );
            }
        }
    }

    #[test]
    fn resolve_address_with_pwd_refuses_ambiguous_same_scheme_inputs() {
        for (base, input) in [
            ("https://store.example/team/", "https:/archive.example/item"),
            ("https://store.example/team/", "https:archive.example/item"),
            ("file:///work/", "file:sub/x"),
        ] {
            let pwd = address::parse(base).unwrap();
            assert_eq!(
                resolve_address(input, Some(&pwd)).unwrap_err().code(),
                ErrorCode::InvalidArgument,
                "{input}"
            );
        }
    }

    #[test]
    fn resolve_address_with_pwd_keeps_unambiguous_targets() {
        for (base, input, expected) in [
            (
                "https://store.example/team/",
                "https://archive.example/item",
                "https://archive.example/item",
            ),
            (
                "s3://bucket/scenes/",
                "https://ARCHIVE.example/a/./b",
                "https://archive.example/a/b",
            ),
            (
                "s3://bucket/scenes/",
                "s3://other/key.usd",
                "s3://other/key.usd",
            ),
            ("file:///work/", "file:///tmp/x.usd", "file:///tmp/x.usd"),
            ("file:///work/", "file:/tmp/x.usd", "file:///tmp/x.usd"),
            (
                "s3://bucket/scenes/",
                "omniverse://SERVER//path/file.usd",
                "omniverse://server/path/file.usd",
            ),
            (
                "s3://bucket/scenes/",
                "main/stage.usd",
                "s3://bucket/scenes/main/stage.usd",
            ),
        ] {
            let pwd = address::parse(base).unwrap();
            assert_eq!(
                resolve_address(input, Some(&pwd)).unwrap().as_str(),
                expected,
                "{input}"
            );
        }
    }
}
