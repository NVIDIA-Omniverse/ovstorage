// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Storage Bucket endpoints: the `/api/buckets/{namespace}/{name}` URL
//! builders, the content `resolve` URL, the JSON models those endpoints
//! answer with, and the NDJSON lines a batch is spelled as. A bucket is flat
//! and unversioned, so no builder here takes a revision.

use serde::Deserialize;

use super::{enc_path, enc_rev};
use crate::HfConnectionConfig;

fn bucket_api_base(config: &HfConnectionConfig) -> String {
    format!("{}/api/buckets/{}", config.endpoint, config.repo_id)
}

/// `GET` — bucket facts: size, file count, visibility, timestamps.
pub(crate) fn bucket_info_url(config: &HfConnectionConfig) -> String {
    bucket_api_base(config)
}

/// `GET` — the bucket's change feed, a `text/event-stream` response the Hub
/// keeps open. A `cursor` query resumes it from a position the stream
/// issued.
pub(crate) fn bucket_events_url(config: &HfConnectionConfig) -> String {
    format!("{}/events", bucket_api_base(config))
}

/// `GET` — the entries under `dir_path` (bucket-relative, no trailing slash,
/// empty = bucket root). The walk's `recursive`, `sort` and `limit` ride as
/// query parameters. The Hub reads the path segment as a raw key prefix
/// (`tree/pap` also lists `papers/…`) and redirects a literal trailing slash
/// away, so a directory is spelled with an encoded trailing slash, which
/// anchors the page to the keys under `dir_path/`.
pub(crate) fn bucket_tree_url(config: &HfConnectionConfig, dir_path: &str) -> String {
    let base = format!("{}/tree", bucket_api_base(config));
    if dir_path.is_empty() {
        base
    } else {
        format!("{base}/{}%2F", enc_path(dir_path))
    }
}

/// `POST` — batched facts for named paths. Only files that exist are
/// returned; a directory prefix and a missing path are both simply absent.
pub(crate) fn bucket_paths_info_url(config: &HfConnectionConfig) -> String {
    format!("{}/paths-info", bucket_api_base(config))
}

/// `GET` — a short-lived Xet write token for the bucket: the CAS endpoint,
/// the token and its expiry. Also the URL hf-xet refreshes the token at.
pub(crate) fn bucket_write_token_url(config: &HfConnectionConfig) -> String {
    format!("{}/xet-write-token", bucket_api_base(config))
}

/// `POST` — one batch of NDJSON operations on the bucket's objects.
pub(crate) fn bucket_batch_url(config: &HfConnectionConfig) -> String {
    format!("{}/batch", bucket_api_base(config))
}

/// `GET` — the Xet store's description of how the file `xet_hash` names is
/// rebuilt, on the store a write token's `cas_url` names (no trailing
/// slash). The store answers `404` for a file it does not hold. The hash is
/// encoded as one path segment, so a value of any shape asks this route and
/// no other.
pub(crate) fn xet_reconstruction_url(cas_url: &str, xet_hash: &str) -> String {
    format!("{cas_url}/v1/reconstructions/{}", enc_rev(xet_hash))
}

/// The segment [`xet_reconstruction_route_url`] asks the reconstruction
/// route with: not hexadecimal, so it names no file.
const XET_NO_FILE_SEGMENT: &str = "zz";

/// `GET` — the reconstruction route of the store at `cas_url`, asked for a
/// segment that can name no file. A store that serves the route refuses the
/// segment with `400`; a store or a gateway that does not serve the route
/// answers as it does for any path it does not know. That tells the route's
/// `404` for a file it does not hold from a `404` for the route itself.
pub(crate) fn xet_reconstruction_route_url(cas_url: &str) -> String {
    xet_reconstruction_url(cas_url, XET_NO_FILE_SEGMENT)
}

/// `GET`/`HEAD` — file content. Answers `302` onto the Xet bridge CDN, with
/// the object's identity in the linked headers of the redirect.
pub(crate) fn bucket_resolve_url(config: &HfConnectionConfig, path: &str) -> String {
    format!(
        "{}/buckets/{}/resolve/{}",
        config.endpoint,
        config.repo_id,
        enc_path(path)
    )
}

/// One bucket tree / paths-info entry. Tolerant of absent fields so a Hub
/// schema addition never fails a page; `type` is the only load-bearing
/// discriminator. A directory entry carries no size or hash.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BucketEntry {
    #[serde(rename = "type")]
    pub(crate) entry_type: String,
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) size: Option<u64>,
    /// The Xet content hash: a content address, and the etag the `resolve`
    /// redirect reports for the same object. It is not a SHA-256 digest.
    #[serde(default)]
    pub(crate) xet_hash: Option<String>,
    #[serde(default)]
    pub(crate) mtime: Option<String>,
    #[serde(default)]
    pub(crate) uploaded_at: Option<String>,
    #[serde(default)]
    pub(crate) content_type: Option<String>,
}

/// Bucket-info projection: only the facts the root `stat` reports are read.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BucketInfo {
    #[serde(default)]
    pub(crate) size: Option<u64>,
    #[serde(default)]
    pub(crate) total_files: Option<u64>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
}

/// The write-token answer of a Storage Bucket's and of a repository's token
/// route: the CAS endpoint the bytes go to, the token's expiry as unix
/// seconds, and the token. An `exp` that is not an integer
/// fails the decode. The token never renders: `Debug` redacts it.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct XetWriteToken {
    pub(crate) cas_url: String,
    pub(crate) exp: u64,
    pub(crate) access_token: String,
}

impl std::fmt::Debug for XetWriteToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XetWriteToken")
            .field("cas_url", &self.cas_url)
            .field("exp", &self.exp)
            .field("access_token", &"<redacted>")
            .finish()
    }
}

/// The batch answer, the same shape on `200` and `422`. Tolerant of absent
/// fields, each reading as its zero: an answer without `success` reads as a
/// failure. `failed` names the operations the Hub refused by path; the error
/// text beside each is reduced to a class as it is decoded, and is kept only
/// behind [`BucketBatchFailureReason`], which renders it for a log event and
/// nowhere else, so it cannot be echoed in an error.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct BucketBatchResponse {
    pub(crate) success: bool,
    pub(crate) processed: u64,
    pub(crate) succeeded: u64,
    pub(crate) failed: Vec<BucketBatchFailure>,
}

/// What a `failed` entry's `error` says of the refusal. The Hub sends free
/// text and no code, so the text is read for one fixed prefix and two fixed
/// sentences when the answer is decoded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum BucketBatchFailureClass {
    /// Any other text, and an absent or non-string `error`.
    #[default]
    Unclassified,
    /// The Hub refused the line's path under its file path rules.
    InvalidPath,
    /// The Hub did not find the content the line names in its Xet store.
    /// An `addFile` line was seen answered this way in two cases: for
    /// content that was never uploaded, and for content whose last object
    /// in the bucket was deleted after the upload and before the line
    /// arrived. In the second case another upload of the content made the
    /// same line succeed. The text does not say which case it is.
    ContentNotInStore,
    /// The Hub did not find the content a `copyFile` line names in the
    /// bucket the line names as its source. A line was seen answered this
    /// way whenever no object the Hub would serve held the hash, in two
    /// cases: the last object holding it had been deleted, and the one
    /// object listed with it had been bound by an `addFile` line the Hub
    /// accepted while the delete of the last other object holding the
    /// same content was being processed. In the second case the listed
    /// object could not be read either, and another upload of the content
    /// made both the read and the same line succeed. The text does not
    /// say which case it is.
    ContentNotInSource,
}

/// The prefix of the `error` the Hub sends for a path its rules refuse.
const INVALID_FILE_PATH_PREFIX: &str = "Invalid file path:";

/// The whole `error` the Hub sends for a line naming content its Xet store
/// does not hold.
const CONTENT_NOT_IN_STORE_TEXT: &str = "File not found in Xet storage";

/// The whole `error` the Hub sends for a `copyFile` line naming content
/// its source bucket does not hold.
const CONTENT_NOT_IN_SOURCE_TEXT: &str =
    "Failed to duplicate file from source repository: file not found in source repo";

/// The most characters a log event carries for one Hub-supplied value.
const LOGGED_TEXT_MAX_CHARS: usize = 200;

/// The fewest characters of a word without a `/` that
/// [`hub_reason_for_log`] replaces as too long to be prose.
const OPAQUE_WORD_MIN_CHARS: usize = 40;

/// The words [`CredentialPosition`] takes as a credential after an
/// `Authorization` or `Proxy-Authorization` header name or `Bearer`: a
/// scheme and its credential, or a credential and the word after it.
const CREDENTIAL_WORDS: u8 = 2;

/// The characters that divide a word into the parts
/// [`CredentialPosition`] names: the punctuation that joins a header
/// name to its value, to an earlier member of a JSON object or to an
/// earlier entry of a list. `/`, `-`, `_` and `.` are not among them, so
/// a path or a hyphenated name is one part.
const PART_ENDS: [char; 14] = [
    ':', '=', ',', ';', '"', '\'', '(', ')', '[', ']', '{', '}', '<', '>',
];

/// `text` as a log event carries a path or an id the Hub supplied: every
/// word holding `://` is replaced by `<url>`, each character
/// [`unprintable_in_log`] names is logged as its escape, and the result
/// ends before the first character, escape or `<url>` that would take it
/// past [`LOGGED_TEXT_MAX_CHARS`] characters. Every other character is
/// logged as sent, white space included, so two paths that differ in
/// their spaces, or in a character logged as an escape, are logged
/// differently.
pub(crate) fn hub_text_for_log(text: &str) -> String {
    rendered_for_log(text, |_| false)
}

/// The value of a header the Hub sent, as [`hub_text_for_log`] renders
/// the text its bytes spell in UTF-8. A header value is bytes, not text:
/// a byte sequence that is not UTF-8 is logged as U+FFFD.
pub(crate) fn hub_header_for_log(value: &[u8]) -> String {
    hub_text_for_log(&String::from_utf8_lossy(value))
}

/// `text` as a log event carries a `failed` entry's `error`. Beyond what
/// [`hub_text_for_log`] does, a word is replaced by `<redacted>` when it
/// holds `=`, as a query string and a `key=value` pair do, when it holds
/// `hf_`, the prefix of a Hub token, when it has no `/` and is
/// [`OPAQUE_WORD_MIN_CHARS`] characters or longer, as a token or a
/// signature standing alone is, and when [`CredentialPosition`] finds it
/// where a credential stands in an `Authorization` header, whatever its
/// length. These are shapes, not a parse: a short secret standing alone
/// as a word elsewhere is logged as sent.
pub(crate) fn hub_reason_for_log(text: &str) -> String {
    let mut position = CredentialPosition::default();
    rendered_for_log(text, |word| {
        // The position is advanced for every word, whatever its shape.
        let follows_header = position.holds_credential(word);
        follows_header
            || word.contains('=')
            || word.contains("hf_")
            || (!word.contains('/') && word.chars().count() >= OPAQUE_WORD_MIN_CHARS)
    })
}

/// Where the words of a text stand in a quoted `Authorization` header.
/// The [`CREDENTIAL_WORDS`] words after the header name or after `Bearer`
/// are a credential, whatever they are: a scheme is redacted with the
/// credential after it, `Bearer` after the header name included, a
/// credential that is itself the word `bearer` is redacted, and prose
/// after either loses as many words.
#[derive(Default)]
struct CredentialPosition {
    /// How many of the words to come are a credential.
    remaining: u8,
}

impl CredentialPosition {
    /// Whether `word` holds a credential. Called once per word, in order.
    ///
    /// A word is read as the parts a `:`, `=`, `,`, `;`, quote or bracket
    /// divides it into, so `Authorization:Bearer` is the header name and
    /// the scheme, a credential written in one word with either is
    /// found, and so is a header name that follows another member of a
    /// JSON object or of a list in the same word. A part is named by its
    /// text in lower case without the punctuation around it, and a part
    /// of punctuation alone is no word. The header name and `Bearer` are
    /// whole names: `"authorization"` and `Proxy-Authorization` name the
    /// header, `docs/authorization` and `staging-bearer` name nothing.
    /// A word uses up one credential position however many parts it has.
    /// A line break or tab written out as its escape (`\r`, `\n`, `\t`
    /// in backslash characters) divides a word too, so a header name is
    /// found on the second line of a request quoted that way.
    fn holds_credential(&mut self, word: &str) -> bool {
        let mut credential = false;
        let parts = word
            .split(PART_ENDS)
            .flat_map(|part| part.split("\\r"))
            .flat_map(|part| part.split("\\n"))
            .flat_map(|part| part.split("\\t"));
        for part in parts {
            let name = part.trim_matches(|c: char| !c.is_alphanumeric());
            // The position is judged before the name: a name standing
            // where a credential does is one, and it starts a position
            // of its own as any other does. The word counts once.
            if !name.is_empty() && self.remaining > 0 && !credential {
                self.remaining -= 1;
                credential = true;
            }
            if ["authorization", "proxy-authorization", "bearer"]
                .iter()
                .any(|whole| name.eq_ignore_ascii_case(whole))
            {
                self.remaining = CREDENTIAL_WORDS;
            }
        }
        credential
    }
}

/// Whether `c` is logged as its escape: a control character, a character
/// of the Unicode format category (Cf), which holds the bidirectional
/// controls and the zero-width characters, or a line or paragraph
/// separator. None of them shows as itself in a log line, and some reorder
/// or hide the text around them. The format ranges are those of Unicode
/// 16.
fn unprintable_in_log(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{600}'..='\u{605}'
                | '\u{61c}'
                | '\u{6dd}'
                | '\u{70f}'
                | '\u{890}'..='\u{891}'
                | '\u{8e2}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}'
        )
}

/// `text` with each word rendered where it stands: `<url>` for a word
/// holding `://`, `<redacted>` for one `redacted` picks, the word as sent
/// otherwise. A word ends at a white space character and at a character
/// [`unprintable_in_log`] names, so what is logged as two words is two
/// words to `redacted`, which is asked once per word, in order, a word
/// holding `://` included. The characters between words are kept as
/// sent, except that one [`unprintable_in_log`] names is logged as
/// `char::escape_default` writes it, `\t` or `\u{200b}`, which keeps it
/// apart from a space. A backslash is logged as sent, so a text holding
/// an escape's own characters is logged as the escape is. The result
/// holds at most [`LOGGED_TEXT_MAX_CHARS`] characters and ends between
/// two units, a unit being a character logged as sent, an escape or a
/// placeholder: it ends before the first unit that would take it past
/// that length, so it never ends inside an escape or a placeholder.
fn rendered_for_log(text: &str, mut redacted: impl FnMut(&str) -> bool) -> String {
    let ends_word = |c: char| c.is_whitespace() || unprintable_in_log(c);
    let mut logged = String::new();
    let mut room = LOGGED_TEXT_MAX_CHARS;
    // Appends `unit` whole, or nothing when it does not fit.
    let mut fits = |logged: &mut String, unit: &str| {
        let length = unit.chars().count();
        if length > room {
            return false;
        }
        room -= length;
        logged.push_str(unit);
        true
    };
    let mut utf8 = [0; 4];
    // Each piece is a word, possibly empty, and the one character that
    // ends it, if any.
    for piece in text.split_inclusive(ends_word) {
        let word = piece.trim_end_matches(ends_word);
        if !word.is_empty() {
            let picked = redacted(word);
            let whole = if word.contains("://") {
                fits(&mut logged, "<url>")
            } else if picked {
                fits(&mut logged, "<redacted>")
            } else {
                word.chars()
                    .all(|c| fits(&mut logged, c.encode_utf8(&mut utf8)))
            };
            if !whole {
                return logged;
            }
        }
        for c in piece[word.len()..].chars() {
            let whole = if unprintable_in_log(c) {
                fits(&mut logged, &c.escape_default().to_string())
            } else {
                fits(&mut logged, c.encode_utf8(&mut utf8))
            };
            if !whole {
                return logged;
            }
        }
    }
    logged
}

/// A `failed` entry's `error`: the class it falls in, and what the Hub sent,
/// kept for a log event only. `Debug` renders the class and never the text,
/// and the one way to the text is [`Self::for_log`].
#[derive(Clone, Default)]
pub(crate) struct BucketBatchFailureReason {
    class: BucketBatchFailureClass,
    /// The Hub's text; for an `error` that is not a string, the number or
    /// boolean as JSON writes it, or `<object>` or `<array>` in place of a
    /// value whose members are not read; `None` when the entry carries no
    /// `error`.
    text: Option<String>,
}

impl BucketBatchFailureReason {
    pub(crate) fn class(&self) -> BucketBatchFailureClass {
        self.class
    }

    /// What the Hub sent, as [`hub_reason_for_log`] renders it; `None` when
    /// the entry carries no `error`.
    pub(crate) fn for_log(&self) -> Option<String> {
        self.text.as_deref().map(hub_reason_for_log)
    }
}

impl std::fmt::Debug for BucketBatchFailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BucketBatchFailureReason")
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

/// Decodes whatever JSON type the `error` arrives as: a value that is not a
/// string classifies like unrecognised text, so it never fails the decode of
/// the answer around it.
impl<'de> Deserialize<'de> for BucketBatchFailureReason {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let error = serde_json::Value::deserialize(deserializer)?;
        let class = match error.as_str() {
            Some(text) if text.starts_with(INVALID_FILE_PATH_PREFIX) => {
                BucketBatchFailureClass::InvalidPath
            }
            Some(CONTENT_NOT_IN_STORE_TEXT) => BucketBatchFailureClass::ContentNotInStore,
            Some(CONTENT_NOT_IN_SOURCE_TEXT) => BucketBatchFailureClass::ContentNotInSource,
            _ => BucketBatchFailureClass::Unclassified,
        };
        let text = match error {
            serde_json::Value::Null => None,
            serde_json::Value::String(text) => Some(text),
            serde_json::Value::Object(_) => Some("<object>".to_string()),
            serde_json::Value::Array(_) => Some("<array>".to_string()),
            other => Some(other.to_string()),
        };
        Ok(Self { class, text })
    }
}

/// One refused operation: its path, and what its `error` says.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct BucketBatchFailure {
    pub(crate) path: String,
    #[serde(rename = "error")]
    pub(crate) reason: BucketBatchFailureReason,
}

/// The `addFile` batch line for `path`, naming the committed xet hash and
/// the object's modification time as integer epoch milliseconds (the unit
/// the Hub's own client sends). Newline-terminated.
pub(crate) fn bucket_add_file_line(path: &str, xet_hash: &str, mtime_ms: u64) -> String {
    let mut line = serde_json::json!({
        "type": "addFile",
        "path": path,
        "xetHash": xet_hash,
        "mtime": mtime_ms,
    })
    .to_string();
    line.push('\n');
    line
}

/// The `deleteFile` batch line for `path`. Newline-terminated.
pub(crate) fn bucket_delete_file_line(path: &str) -> String {
    let mut line = serde_json::json!({ "type": "deleteFile", "path": path }).to_string();
    line.push('\n');
    line
}

/// The `sourceRepoType` a `copyFile` line names for a Storage Bucket source.
const SOURCE_REPO_TYPE_BUCKET: &str = "bucket";

/// The `copyFile` batch line binding `path` to content the bucket named by
/// `source_repo_id` already holds, identified by its xet hash alone: the
/// line carries no source path. `mtime` is integer epoch milliseconds, as
/// the Hub's own client sends it. Newline-terminated.
pub(crate) fn bucket_copy_file_line(
    path: &str,
    xet_hash: &str,
    mtime_ms: u64,
    source_repo_id: &str,
) -> String {
    let mut line = serde_json::json!({
        "type": "copyFile",
        "path": path,
        "xetHash": xet_hash,
        "mtime": mtime_ms,
        "sourceRepoType": SOURCE_REPO_TYPE_BUCKET,
        "sourceRepoId": source_repo_id,
    })
    .to_string();
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn bucket_config() -> HfConnectionConfig {
        let mut config = HashMap::new();
        config.insert(
            "repo_id".into(),
            ovstorage_plugin::ConfigValue::String("acme/demo".into()),
        );
        config.insert(
            "repo_type".into(),
            ovstorage_plugin::ConfigValue::String("bucket".into()),
        );
        crate::__test_only_parse_config(&config).unwrap()
    }

    /// No bucket URL carries a revision segment: the API family sits under
    /// `/api/buckets/`, and content resolves under `/buckets/`.
    #[test]
    fn bucket_url_spelling_has_no_revision_segment() {
        let config = bucket_config();
        assert_eq!(
            bucket_info_url(&config),
            "https://huggingface.co/api/buckets/acme/demo"
        );
        assert_eq!(
            bucket_events_url(&config),
            "https://huggingface.co/api/buckets/acme/demo/events"
        );
        assert_eq!(
            bucket_tree_url(&config, ""),
            "https://huggingface.co/api/buckets/acme/demo/tree"
        );
        assert_eq!(
            bucket_tree_url(&config, "data/sub dir"),
            "https://huggingface.co/api/buckets/acme/demo/tree/data/sub%20dir%2F",
            "a directory path ends in an encoded slash so the Hub anchors the page under it"
        );
        assert_eq!(
            bucket_paths_info_url(&config),
            "https://huggingface.co/api/buckets/acme/demo/paths-info"
        );
        assert_eq!(
            bucket_resolve_url(&config, "data/a b.bin"),
            "https://huggingface.co/buckets/acme/demo/resolve/data/a%20b.bin"
        );
        assert_eq!(
            bucket_write_token_url(&config),
            "https://huggingface.co/api/buckets/acme/demo/xet-write-token"
        );
        assert_eq!(
            bucket_batch_url(&config),
            "https://huggingface.co/api/buckets/acme/demo/batch"
        );
        assert_eq!(
            xet_reconstruction_url("https://cas.example", "0a1b"),
            "https://cas.example/v1/reconstructions/0a1b"
        );
        assert_eq!(
            xet_reconstruction_url("https://cas.example", "../v1/xorbs?x"),
            "https://cas.example/v1/reconstructions/..%2Fv1%2Fxorbs%3Fx",
            "the hash is one path segment"
        );
        assert_eq!(
            xet_reconstruction_route_url("https://cas.example"),
            "https://cas.example/v1/reconstructions/zz",
            "the route is asked for a segment that is no hash"
        );
    }

    /// Each batch line is one newline-terminated JSON object: `addFile`
    /// carries the path, the hash and an integer `mtime`; `deleteFile` the
    /// path alone. Path text is JSON-escaped, never interpolated.
    #[test]
    fn batch_lines_are_newline_terminated_json_with_an_integer_mtime() {
        let add = bucket_add_file_line("data/a \"b\".bin", "abc123", 1_700_000_000_123);
        assert!(add.ends_with('\n') && add.matches('\n').count() == 1);
        let add: serde_json::Value = serde_json::from_str(add.trim_end()).unwrap();
        assert_eq!(add["type"], "addFile");
        assert_eq!(add["path"], "data/a \"b\".bin");
        assert_eq!(add["xetHash"], "abc123");
        assert_eq!(add["mtime"], serde_json::json!(1_700_000_000_123u64));
        assert!(add["mtime"].is_u64(), "mtime is an integer, not text");
        assert_eq!(add.as_object().unwrap().len(), 4);

        let delete = bucket_delete_file_line("data/a.bin");
        assert!(delete.ends_with('\n'));
        let delete: serde_json::Value = serde_json::from_str(delete.trim_end()).unwrap();
        assert_eq!(
            delete,
            serde_json::json!({ "type": "deleteFile", "path": "data/a.bin" })
        );
    }

    /// The `copyFile` line is one newline-terminated JSON object of exactly
    /// six keys: the destination path, the hash that identifies the content,
    /// an integer `mtime`, and the source bucket by type and id. It names no
    /// source path, and path text is JSON-escaped, never interpolated.
    #[test]
    fn the_copy_file_line_names_the_hash_and_the_source_bucket() {
        let copy =
            bucket_copy_file_line("data/b \"c\".bin", "abc123", 1_700_000_000_123, "acme/demo");
        assert!(copy.ends_with('\n') && copy.matches('\n').count() == 1);
        let copy: serde_json::Value = serde_json::from_str(copy.trim_end()).unwrap();
        assert_eq!(copy["type"], "copyFile");
        assert_eq!(copy["path"], "data/b \"c\".bin");
        assert_eq!(copy["xetHash"], "abc123");
        assert_eq!(copy["mtime"], serde_json::json!(1_700_000_000_123u64));
        assert!(copy["mtime"].is_u64(), "mtime is an integer, not text");
        assert_eq!(copy["sourceRepoType"], "bucket");
        assert_eq!(copy["sourceRepoId"], "acme/demo");
        assert_eq!(copy.as_object().unwrap().len(), 6);
    }

    /// The batch answer decodes on both shapes the Hub documents, reads a
    /// missing `success` as failure, and renders none of the error text
    /// beside each failed path.
    #[test]
    fn batch_answers_decode_tolerantly_without_rendering_the_error_text() {
        let full: BucketBatchResponse = serde_json::from_str(
            r#"{"success":false,"processed":1,"succeeded":0,
                "failed":[{"path":"data/a.bin","error":"SECRET TEXT"}]}"#,
        )
        .unwrap();
        assert!(!full.success);
        assert_eq!((full.processed, full.succeeded), (1, 0));
        assert_eq!(full.failed.len(), 1);
        assert_eq!(full.failed[0].path, "data/a.bin");
        assert_eq!(
            full.failed[0].reason.class(),
            BucketBatchFailureClass::Unclassified
        );
        assert!(!format!("{full:?}").contains("SECRET TEXT"));
        assert_eq!(
            full.failed[0].reason.for_log().as_deref(),
            Some("SECRET TEXT"),
            "the text is kept for a log event"
        );
        let ok: BucketBatchResponse =
            serde_json::from_str(r#"{"success":true,"processed":1,"succeeded":1,"failed":[]}"#)
                .unwrap();
        assert!(ok.success && ok.failed.is_empty());
        let bare: BucketBatchResponse = serde_json::from_str("{}").unwrap();
        assert!(
            !bare.success,
            "an answer without `success` reads as a failure"
        );
    }

    /// A `failed` entry's `error` is free text with no code. Three texts are
    /// told apart: the one the Hub sends for a path its rules refuse, by its
    /// prefix, and the ones it sends for content its Xet store does not hold
    /// and for content a copy's source bucket does not hold, each as the
    /// whole text. Every other text, an absent `error` and an `error`
    /// that is not a string are unclassified, and `Debug` renders none of
    /// the text.
    #[test]
    fn a_failed_entry_is_classed_by_its_error_text_and_renders_none_of_it() {
        const PATH_RULE: &str = "Invalid file path: Path must not contain '../'";
        const NOT_IN_STORE: &str = "File not found in Xet storage";
        const NO_SOURCE: &str =
            "Failed to duplicate file from source repository: file not found in source repo";
        let answer: BucketBatchResponse = serde_json::from_value(serde_json::json!({
            "success": false,
            "processed": 11,
            "succeeded": 0,
            "failed": [
                { "path": "data/a.bin", "error": PATH_RULE },
                { "path": "data/b.bin", "error": NOT_IN_STORE },
                { "path": "data/c.bin", "error": NO_SOURCE },
                { "path": "data/d.bin" },
                { "path": "data/e.bin", "error": { "message": PATH_RULE } },
                { "path": "data/f.bin", "error": format!("refused. {PATH_RULE}") },
                { "path": "data/g.bin", "error": format!("{NOT_IN_STORE} for this bucket") },
                { "path": "data/h.bin", "error": { "message": NOT_IN_STORE } },
                { "path": "data/i.bin", "error": format!("{NO_SOURCE} acme/demo") },
                { "path": "data/j.bin", "error": { "message": NO_SOURCE } },
                {
                    "path": "data/k.bin",
                    "error": "Failed to duplicate file from source repository: forbidden",
                },
            ],
        }))
        .unwrap();
        let classes: Vec<_> = answer
            .failed
            .iter()
            .map(|failure| failure.reason.class())
            .collect();
        assert_eq!(
            classes,
            vec![
                BucketBatchFailureClass::InvalidPath,
                BucketBatchFailureClass::ContentNotInStore,
                BucketBatchFailureClass::ContentNotInSource,
                BucketBatchFailureClass::Unclassified,
                BucketBatchFailureClass::Unclassified,
                BucketBatchFailureClass::Unclassified,
                BucketBatchFailureClass::Unclassified,
                BucketBatchFailureClass::Unclassified,
                BucketBatchFailureClass::Unclassified,
                BucketBatchFailureClass::Unclassified,
                BucketBatchFailureClass::Unclassified,
            ]
        );
        assert_eq!(answer.failed[4].path, "data/e.bin");
        let rendered = format!("{answer:?}");
        for text in [PATH_RULE, NOT_IN_STORE, NO_SOURCE, "must not contain"] {
            assert!(!rendered.contains(text), "{text}: {rendered}");
        }
    }

    /// What a log event carries of a failed entry is the Hub's text for a
    /// string, the value for a number or a boolean, a placeholder for an
    /// object or an array, whose members are never logged, and nothing for
    /// an absent `error`.
    #[test]
    fn a_failed_entry_keeps_its_error_for_a_log_event_only() {
        let answer: BucketBatchResponse = serde_json::from_value(serde_json::json!({
            "failed": [
                { "path": "a", "error": "File not found in Xet storage" },
                { "path": "b", "error": { "code": 7, "sig": "short-secret" } },
                { "path": "c" },
                { "path": "d", "error": null },
                { "path": "e", "error": ["short-secret"] },
                { "path": "f", "error": 422 },
                { "path": "g", "error": false },
            ],
        }))
        .unwrap();
        let logged: Vec<_> = answer
            .failed
            .iter()
            .map(|failure| failure.reason.for_log())
            .collect();
        assert_eq!(
            logged,
            vec![
                Some("File not found in Xet storage".to_string()),
                Some("<object>".to_string()),
                None,
                None,
                Some("<array>".to_string()),
                Some("422".to_string()),
                Some("false".to_string()),
            ]
        );
    }

    /// A Hub-supplied value reaches a log event without any URL it holds,
    /// so without a signed query, with each control character as its escape,
    /// and cut at a fixed length on a character boundary.
    #[test]
    fn hub_text_is_logged_without_urls_or_control_characters_and_bounded() {
        assert_eq!(
            hub_text_for_log("File not found in Xet storage"),
            "File not found in Xet storage"
        );
        assert_eq!(
            hub_text_for_log(
                "fetch of https://cas.example/x?X-Amz-Signature=abc&token=hf_secret failed"
            ),
            "fetch of <url> failed"
        );
        assert_eq!(
            hub_text_for_log("see (s3://bucket/key?sig=1) for more"),
            "see <url> for more",
            "a word holding a URL is dropped whole"
        );
        assert_eq!(
            hub_text_for_log("line one\r\nline\ttwo\u{1b}[31m"),
            "line one\\r\\nline\\ttwo\\u{1b}[31m",
            "each control character is logged as its escape"
        );
        let long = "é".repeat(LOGGED_TEXT_MAX_CHARS + 50);
        let logged = hub_text_for_log(&long);
        assert_eq!(logged.chars().count(), LOGGED_TEXT_MAX_CHARS);
        assert_eq!(hub_text_for_log(""), "");
    }

    /// The white space of a Hub-supplied value is logged as sent, so two
    /// object keys that differ only in their spaces are logged differently,
    /// and a word replaced by `<url>` keeps the white space around it.
    #[test]
    fn hub_text_is_logged_with_the_white_space_it_was_sent_with() {
        assert_eq!(hub_text_for_log("data/a b.bin"), "data/a b.bin");
        assert_eq!(hub_text_for_log("data/a  b.bin"), "data/a  b.bin");
        assert_ne!(
            hub_text_for_log("data/a b.bin"),
            hub_text_for_log("data/a  b.bin")
        );
        assert_eq!(hub_text_for_log(" data/a.bin  "), " data/a.bin  ");
        assert_eq!(hub_text_for_log("a\u{a0}b"), "a\u{a0}b");
        assert_eq!(
            hub_text_for_log("see  s3://bucket/key?sig=1   now "),
            "see  <url>   now "
        );
        assert_eq!(
            hub_reason_for_log("token  hf_abc\t rejected"),
            "token  <redacted>\\t rejected"
        );
    }

    /// A character of the Unicode format category, a bidirectional control
    /// or a zero-width character, and a line or paragraph separator reach
    /// no log event: each is logged as its escape, in a path, an id and a
    /// reason alike, so keys that differ only in such a character, or in
    /// having a space in its place, are logged differently. A letter
    /// beside one is logged as sent.
    #[test]
    fn hub_text_is_logged_without_format_characters() {
        assert_eq!(
            hub_text_for_log("data/\u{202e}nib.exe\u{202c}.txt"),
            "data/\\u{202e}nib.exe\\u{202c}.txt",
            "a right-to-left override and its pop"
        );
        assert_eq!(
            hub_text_for_log("a\u{200b}b\u{200d}c\u{feff}d\u{2066}e\u{2069}f\u{ad}g"),
            "a\\u{200b}b\\u{200d}c\\u{feff}d\\u{2066}e\\u{2069}f\\u{ad}g"
        );
        assert_eq!(
            hub_text_for_log("Root=1\u{200f}-6aff"),
            "Root=1\\u{200f}-6aff"
        );
        assert_eq!(
            hub_text_for_log("one\u{2028}two\u{2029}three"),
            "one\\u{2028}two\\u{2029}three"
        );
        assert_eq!(
            hub_reason_for_log("File not\u{202e} found\u{e0041}"),
            "File not\\u{202e} found\\u{e0041}"
        );
        let keys = [
            "data/a b.bin",
            "data/a\tb.bin",
            "data/a\u{200b}b.bin",
            "data/a\u{202e}b.bin",
        ];
        for (at, key) in keys.iter().enumerate() {
            for other in &keys[at + 1..] {
                assert_ne!(hub_text_for_log(key), hub_text_for_log(other));
            }
        }
        assert_eq!(hub_text_for_log("données/été.bin"), "données/été.bin");
    }

    /// A `failed` entry's `error` reaches a log event without the words
    /// shaped like a credential: a query string or a `key=value` pair with
    /// no scheme before it, a word holding a Hub token's prefix, and a long
    /// word without a `/`, and the two words after an `Authorization`
    /// header name or `Bearer`, however the header is spelled. Prose, a
    /// path and a short word are logged as sent, and a path or an id
    /// rendered by `hub_text_for_log` keeps a word the reason would lose.
    #[test]
    fn a_hub_reason_is_logged_without_words_shaped_like_a_credential() {
        assert_eq!(
            hub_reason_for_log("File not found in Xet storage"),
            "File not found in Xet storage"
        );
        assert_eq!(
            hub_reason_for_log("upload to cas.example/x?X-Amz-Signature=abc failed"),
            "upload to <redacted> failed"
        );
        assert_eq!(
            hub_reason_for_log("GET /api/buckets/o/b/xet-write-token?token=hf_abc refused"),
            "GET <redacted> refused"
        );
        assert_eq!(
            hub_reason_for_log("token hf_abc rejected"),
            "token <redacted> rejected"
        );
        assert_eq!(
            hub_reason_for_log("Authorization: Bearer (hf_abc)"),
            "Authorization: <redacted> <redacted>"
        );
        assert_eq!(hub_reason_for_log("sig=abc"), "<redacted>");
        let short = "123e4567-e89b-12d3-a456-426614174000";
        assert!(short.len() < OPAQUE_WORD_MIN_CHARS);
        assert_eq!(
            hub_reason_for_log(&format!("token {short} expired")),
            format!("token {short} expired"),
            "a short word standing alone is logged as sent"
        );
        assert_eq!(
            hub_reason_for_log(&format!(
                "refused Authorization: Bearer {short} for this bucket"
            )),
            "refused Authorization: <redacted> <redacted> <redacted> this bucket",
            "the words after `Bearer` are redacted whatever their length or prefix"
        );
        assert_eq!(
            hub_reason_for_log(&format!("bad header (bearer {short})")),
            "bad header (bearer <redacted>"
        );
        assert_eq!(
            hub_reason_for_log(&format!("bad header \"Authorization\": \"Bearer {short}\"")),
            "bad header \"Authorization\": <redacted> <redacted>"
        );
        assert_eq!(
            hub_reason_for_log(&format!("authorization: {short} refused")),
            "authorization: <redacted> <redacted>",
            "a header quoted without a scheme"
        );
        assert_eq!(
            hub_reason_for_log("Proxy-Authorization: Basic dXNlcjpwYXNz refused"),
            "Proxy-Authorization: <redacted> <redacted> refused"
        );
        assert_eq!(
            hub_reason_for_log(&format!("Authorization: Token {short} refused")),
            "Authorization: <redacted> <redacted> refused",
            "a scheme the rule does not know is redacted with its credential"
        );
        assert_eq!(
            hub_reason_for_log(&format!("invalid bearer token {short}")),
            "invalid bearer <redacted> <redacted>"
        );
        assert_eq!(
            hub_reason_for_log(&format!("Authorization : {short}")),
            "Authorization : <redacted>",
            "a word of punctuation alone does not stand as the credential"
        );
        assert_eq!(
            hub_reason_for_log(&format!("Bearer - {short}")),
            "Bearer - <redacted>"
        );
        assert_eq!(
            hub_reason_for_log(&format!("refused Authorization:{short}")),
            "refused <redacted>",
            "a credential written in one word with the header name"
        );
        assert_eq!(hub_reason_for_log(&format!("Bearer:{short}")), "<redacted>");
        assert_eq!(
            hub_reason_for_log("{\"authorization\":\"abc123\"}"),
            "<redacted>"
        );
        assert_eq!(
            hub_reason_for_log(&format!("Authorization:Bearer {short}")),
            "<redacted> <redacted>"
        );
        assert_eq!(
            hub_reason_for_log("Authorization: Bearer\u{200b}abc123shorttoken"),
            "Authorization: <redacted>\\u{200b}<redacted>",
            "a character logged as an escape ends a word as white space does"
        );
        assert_eq!(
            hub_reason_for_log("Bearer\0abc123shorttoken"),
            "Bearer\\u{0}<redacted>"
        );
        assert_eq!(
            hub_reason_for_log("Basic checks failed"),
            "Basic checks failed",
            "a scheme name away from the header is prose"
        );
        let opaque = "A1b2".repeat(OPAQUE_WORD_MIN_CHARS / 4);
        assert_eq!(
            hub_reason_for_log(&format!("token {opaque} expired")),
            "token <redacted> expired"
        );
        assert_eq!(
            hub_reason_for_log(&format!("token {} expired", &opaque[1..])),
            format!("token {} expired", &opaque[1..]),
            "a word under the length is logged as sent"
        );
        let nested = format!("Invalid file path: dir/{opaque}/../x");
        assert_eq!(
            hub_reason_for_log(&nested),
            nested,
            "a long word holding a `/` is a path"
        );
        assert_eq!(
            hub_reason_for_log("see https://cas.example/x?sig=1 now"),
            "see <url> now"
        );
        assert_eq!(
            hub_text_for_log("year=2026/part.bin"),
            "year=2026/part.bin",
            "a path keeps a word holding `=`"
        );
        assert_eq!(hub_reason_for_log("year=2026/part.bin"), "<redacted>");
        assert_eq!(
            hub_text_for_log("Bearer notes.txt"),
            "Bearer notes.txt",
            "a path keeps the word after `Bearer`"
        );
        assert_eq!(
            hub_text_for_log("authorization: a.bin"),
            "authorization: a.bin"
        );
    }

    /// The header name and `Bearer` are whole names, and a word standing
    /// where a credential does is redacted whatever it is: a credential
    /// that ends in one of the names, or is one, is not read as a name
    /// and logged, and a path that ends in one starts no credential.
    #[test]
    fn a_credential_is_found_by_where_it_stands_and_a_name_only_by_its_whole_word() {
        assert_eq!(
            hub_reason_for_log("Authorization: Bearer staging-bearer"),
            "Authorization: <redacted> <redacted>",
            "a credential ending in `bearer`"
        );
        assert_eq!(
            hub_reason_for_log("Authorization: Bearer my-authorization refused"),
            "Authorization: <redacted> <redacted> <redacted>"
        );
        assert_eq!(
            hub_reason_for_log("path docs/authorization already exists"),
            "path docs/authorization already exists",
            "a path ending in the header name is prose"
        );
        assert_eq!(
            hub_reason_for_log("key staging-bearer already exists"),
            "key staging-bearer already exists"
        );
        assert_eq!(
            hub_reason_for_log("Authorization: Bearer bearer"),
            "Authorization: <redacted> <redacted>",
            "a credential that is the word `bearer`"
        );
        assert_eq!(
            hub_reason_for_log("Authorization: Bearer authorization"),
            "Authorization: <redacted> <redacted>"
        );
        assert_eq!(
            hub_reason_for_log("refused Bearer bearer"),
            "refused Bearer <redacted>"
        );
        assert_eq!(
            hub_reason_for_log("Authorization: authorization refused"),
            "Authorization: <redacted> <redacted>",
            "a header quoted without a scheme"
        );
        assert_eq!(
            hub_reason_for_log("Authorization:bearer"),
            "<redacted>",
            "in one word with the header name"
        );
    }

    /// A header name is found where it shares its word with an earlier
    /// member of a JSON object, an earlier entry of a list or a bracket,
    /// and the credential after it is redacted.
    #[test]
    fn a_header_name_is_found_after_other_text_in_its_word() {
        assert_eq!(
            hub_reason_for_log(r#"{"path":"a","authorization":"Basic dXNlcjpwYXNz"}"#),
            "<redacted> <redacted>",
            "a JSON key after another member"
        );
        assert_eq!(
            hub_reason_for_log("headers accept,authorization: abc123"),
            "headers accept,authorization: <redacted>",
            "a header name in a comma-separated list"
        );
        assert_eq!(
            hub_reason_for_log(r#"refused headers["authorization"] abc123 again"#),
            r#"refused headers["authorization"] <redacted> <redacted>"#
        );
    }

    /// A word standing where a credential does uses up one of the two
    /// positions however many `:` it holds, so the word after it is
    /// redacted too and the one after that is not.
    #[test]
    fn a_word_in_a_credential_position_counts_once_whatever_it_holds() {
        assert_eq!(
            hub_reason_for_log("Authorization: 12:30 s3cr3t later"),
            "Authorization: <redacted> <redacted> later"
        );
        assert_eq!(
            hub_reason_for_log("refused Bearer a:b s3cr3t later"),
            "refused Bearer <redacted> <redacted> later"
        );
        assert_eq!(
            hub_reason_for_log("Authorization: a,b;c s3cr3t later"),
            "Authorization: <redacted> <redacted> later"
        );
    }

    /// A request quoted with its line breaks written out as escapes still
    /// shows its header name: the escape divides the word, a path that
    /// only ends in the name does not.
    #[test]
    fn a_header_name_is_found_after_a_written_out_line_break() {
        assert_eq!(
            hub_reason_for_log("HTTP/1.1\\r\\nAuthorization: Basic dXNlcjpwYXNz refused"),
            "HTTP/1.1\\r\\nAuthorization: <redacted> <redacted> refused"
        );
        assert_eq!(
            hub_reason_for_log("accept: */*\\nbearer abc123 xyz789 refused"),
            "accept: */*\\nbearer <redacted> <redacted> refused"
        );
        assert_eq!(
            hub_reason_for_log("path docs\\authorization already exists"),
            "path docs\\authorization already exists"
        );
    }

    /// A logged value ends between two units: where the length runs out
    /// inside an escape or a placeholder, the value ends before it, and a
    /// value that fits to the last character is logged whole.
    #[test]
    fn a_logged_value_never_ends_inside_an_escape_or_a_placeholder() {
        // The documented limit, not whatever the constant holds.
        assert_eq!(LOGGED_TEXT_MAX_CHARS, 200);
        let max = 200;
        let filler = |length: usize| "a".repeat(length);

        let logged = hub_text_for_log(&(filler(max - 3) + "\u{202e}tail"));
        assert_eq!(logged, filler(max - 3), "an escape of eight characters");
        let logged = hub_text_for_log(&(filler(max - 1) + "\ttail"));
        assert_eq!(logged, filler(max - 1), "an escape of two characters");
        assert_eq!(
            hub_text_for_log(&(filler(max - 8) + "\u{202e}tail")),
            filler(max - 8) + "\\u{202e}",
            "an escape that ends at the length is logged"
        );

        let logged = hub_text_for_log(&format!("{} s3://bucket/key", filler(max - 3)));
        assert_eq!(logged, format!("{} ", filler(max - 3)), "`<url>` cut");
        let logged = hub_reason_for_log(&format!("{} token=abc", "a ".repeat((max - 4) / 2)));
        assert_eq!(logged, "a ".repeat((max - 4) / 2) + " ", "`<redacted>` cut");
        assert_eq!(
            hub_reason_for_log(&format!("{}  token=abc tail", "a ".repeat((max - 12) / 2))),
            "a ".repeat((max - 12) / 2) + "  <redacted>",
            "a placeholder that ends at the length is logged"
        );

        assert_eq!(hub_text_for_log(&filler(max)), filler(max));
        assert_eq!(hub_text_for_log(&filler(max + 1)), filler(max));
        assert_eq!(
            hub_text_for_log(&format!("{}/b", filler(max - 1))),
            format!("{}/", filler(max - 1)),
            "a word logged as sent is cut at a character"
        );
    }

    /// A header value is rendered from its bytes: UTF-8 text beyond ASCII
    /// is kept and escaped as any Hub-supplied text is, and bytes that are
    /// no UTF-8 are logged as U+FFFD, not dropped.
    #[test]
    fn a_header_value_is_logged_from_its_bytes() {
        assert_eq!(hub_header_for_log(b"Root=1-6aff"), "Root=1-6aff");
        assert_eq!(
            hub_header_for_log("Root=1\u{200f}-6aff".as_bytes()),
            "Root=1\\u{200f}-6aff"
        );
        assert_eq!(
            hub_header_for_log("id-\u{e9}t\u{e9}".as_bytes()),
            "id-\u{e9}t\u{e9}"
        );
        assert_eq!(hub_header_for_log(b"id-\xff-end"), "id-\u{fffd}-end");
        assert_eq!(hub_header_for_log(b""), "");
    }

    /// The write token's `exp` is an integer of unix seconds; a float or a
    /// string fails the decode, and the token never renders in `Debug`.
    #[test]
    fn the_write_token_takes_an_integer_exp_and_redacts_the_token() {
        let token: XetWriteToken = serde_json::from_str(
            r#"{"casUrl":"https://cas.example","exp":1700000000,"accessToken":"cas-secret"}"#,
        )
        .unwrap();
        assert_eq!(token.cas_url, "https://cas.example");
        assert_eq!(token.exp, 1_700_000_000);
        assert_eq!(token.access_token, "cas-secret");
        assert!(!format!("{token:?}").contains("cas-secret"));
        for body in [
            r#"{"casUrl":"https://cas.example","exp":1.7e9,"accessToken":"t"}"#,
            r#"{"casUrl":"https://cas.example","exp":"1700000000","accessToken":"t"}"#,
            r#"{"casUrl":"https://cas.example","exp":-5,"accessToken":"t"}"#,
            r#"{"casUrl":"https://cas.example","accessToken":"t"}"#,
        ] {
            assert!(
                serde_json::from_str::<XetWriteToken>(body).is_err(),
                "{body}"
            );
        }
    }
}
