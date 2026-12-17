// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Commit endpoints: the `preupload` and `commit` URL builders, their wire
//! models, the NDJSON body a commit is spelled as, and the recognition of the
//! three commit refusals the Hub states in words only: binary content, an LFS
//! object its store does not hold, and an occupied path. A commit's lines are
//! a content `file` line, an `lfsFile` line naming an object, a `deletedFile`
//! line, and the rename line, a `file` line that carries `oldPath` and no
//! content. The Hub applies a commit's lines in the order they are spelled,
//! so the builder keeps them in the order its methods are called: a rename
//! over an existing file spells the `deletedFile` line for the destination
//! ahead of the rename line. Only repositories take commits; a Storage Bucket
//! has no git history.

use base64::Engine as _;
use serde::Deserialize;
use sha1::Digest as _;

use super::bucket::hub_reason_for_log;
use super::enc_rev;
use super::repo::api_base;
use crate::HfConnectionConfig;

/// The `Content-Type` of an NDJSON commit body.
pub(crate) const NDJSON_CONTENT_TYPE: &str = "application/x-ndjson";
/// The leading bytes `preupload` wants beside each file's size, so the Hub can
/// classify the file (regular blob or LFS object) and apply `.gitattributes`.
pub(crate) const PREUPLOAD_SAMPLE_BYTES: usize = 512;

/// `POST` — classifies each named file as a regular blob or an LFS object
/// before it is committed on `revision`.
pub(crate) fn preupload_url(config: &HfConnectionConfig, revision: &str) -> String {
    format!("{}/preupload/{}", api_base(config), enc_rev(revision))
}

/// `POST` — one atomic commit on `revision`, spelled as NDJSON lines.
pub(crate) fn commit_url(config: &HfConnectionConfig, revision: &str) -> String {
    format!("{}/commit/{}", api_base(config), enc_rev(revision))
}

/// The `preupload` request for one file: its path, full size, and the
/// base64 of its first [`PREUPLOAD_SAMPLE_BYTES`].
pub(crate) fn preupload_body(path: &str, size: u64, sample: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "files": [{
            "path": path,
            "size": size,
            "sample": base64::engine::general_purpose::STANDARD.encode(sample),
        }]
    })
}

/// The `preupload` answer. Tolerant of absent fields at the wire, so a Hub
/// schema change is read before it is judged; the write path decides what an
/// absent classification means, and reads none of them as permission.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct PreuploadResponse {
    #[serde(default)]
    pub(crate) files: Vec<PreuploadFile>,
}

/// One classified file: `upload_mode` is `regular` or `lfs`, `should_ignore`
/// says whether the repository's ignore rules exclude the path (`None` when
/// the Hub did not say), and `oid` names the content already at that path,
/// when any is: the git blob id of a regular file, the content sha256 of an
/// LFS file.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PreuploadFile {
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) upload_mode: Option<String>,
    #[serde(default)]
    pub(crate) should_ignore: Option<bool>,
    #[serde(default)]
    pub(crate) oid: Option<String>,
}

/// The `commit` answer: the new commit's id is the only field read.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommitResponse {
    pub(crate) commit_oid: String,
}

/// The words the Hub's refusal of a commit opens with when an inline `file`
/// line carries content the Hub judges binary. The refusal is a `400` with no
/// `x-error-code`; these words, in the `x-error-message` header and in the
/// body's `error` string, are the only thing that tells it from a malformed
/// commit. They precede the path the refusal goes on to name, so a path
/// cannot spell them at the start. The text is matched, never reported.
pub(crate) const BINARY_REFUSAL_OPENING: &str =
    "Your push was rejected because it contains binary files";

/// The `error` string of a commit refusal's JSON body: the one key read.
#[derive(Deserialize)]
struct CommitRefusal {
    error: String,
}

/// The words the Hub's refusal of a commit opens with when an `lfsFile` line
/// names an object its LFS store does not hold. The refusal is a `400` with
/// no `x-error-code`, and the words precede the path it goes on to name.
/// Matched, never reported.
pub(crate) const LFS_OBJECT_MISSING_OPENING: &str =
    "Your push was rejected because an LFS pointer pointed to a file that does not exist";

/// The words the Hub's `409` to a commit opens with when a path the commit
/// creates is occupied; the quoted path follows them. Matched, never
/// reported.
const PATH_OCCUPIED_OPENING: &str = "A file or folder with the name";

/// The words that same `409` ends with, after the quoted path.
const PATH_OCCUPIED_CLOSING: &str = "already exists";

/// Whether the text of a commit refusal passes `test`: the `x-error-message`
/// header, or the `error` string of the JSON `body`. A body that is not that
/// JSON shape, and a header that is not text, say nothing. The header and
/// the body of one refusal differ in whitespace, so a test reads the words a
/// text opens or closes with and never a whole text. The text reaches the
/// test and nothing else.
fn refusal_text_is(
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
    test: impl Fn(&str) -> bool,
) -> bool {
    let in_header = headers
        .get("x-error-message")
        .and_then(|value| value.to_str().ok())
        .is_some_and(&test);
    in_header
        || serde_json::from_slice::<CommitRefusal>(body).is_ok_and(|refusal| test(&refusal.error))
}

/// Whether a `400` commit answer is the binary-content refusal: the
/// `x-error-message` header, or the `error` string of the JSON `body`,
/// opens with [`BINARY_REFUSAL_OPENING`].
pub(crate) fn is_binary_refusal(headers: &reqwest::header::HeaderMap, body: &[u8]) -> bool {
    refusal_text_is(headers, body, |text| {
        text.starts_with(BINARY_REFUSAL_OPENING)
    })
}

/// Whether a `400` commit answer is the Hub refusing an `lfsFile` line whose
/// object its LFS store does not hold: the `x-error-message` header, or the
/// `error` string of the JSON `body`, opens with
/// [`LFS_OBJECT_MISSING_OPENING`].
pub(crate) fn is_missing_lfs_object_refusal(
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
) -> bool {
    refusal_text_is(headers, body, |text| {
        text.starts_with(LFS_OBJECT_MISSING_OPENING)
    })
}

/// The text of a missing-LFS-object refusal as a log event carries it: the
/// `error` string of the JSON `body`, or the `x-error-message` header,
/// whichever opens with [`LFS_OBJECT_MISSING_OPENING`], the body first
/// because the header collapses its white space; rendered as
/// [`hub_reason_for_log`] does. `None` when neither opens with those words.
/// The one way a refusal's text leaves this module.
pub(crate) fn missing_lfs_object_refusal_for_log(
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
) -> Option<String> {
    let in_body = serde_json::from_slice::<CommitRefusal>(body)
        .ok()
        .map(|refusal| refusal.error);
    let in_header = headers
        .get("x-error-message")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    [in_body, in_header]
        .into_iter()
        .flatten()
        .find(|text| text.starts_with(LFS_OBJECT_MISSING_OPENING))
        .map(|text| hub_reason_for_log(&text))
}

/// Whether a `409` commit answer is the Hub reporting a path the commit
/// creates as occupied: the `x-error-message` header, or the `error` string
/// of the JSON `body`, opens with `A file or folder with the name` and ends
/// with `already exists`. A `409` with any other text says something else,
/// and a status alone does not say the destination exists. Matched, never
/// reported.
pub(crate) fn is_path_occupied_refusal(headers: &reqwest::header::HeaderMap, body: &[u8]) -> bool {
    refusal_text_is(headers, body, |text| {
        let text = text.trim_end();
        text.len() > PATH_OCCUPIED_OPENING.len() + PATH_OCCUPIED_CLOSING.len()
            && text.starts_with(PATH_OCCUPIED_OPENING)
            && text.ends_with(PATH_OCCUPIED_CLOSING)
    })
}

/// One commit as the Hub reads it: a `header` line, then one line per
/// operation, each a JSON object spelled `{"key": …, "value": …}` and
/// terminated by a newline.
pub(crate) struct NdjsonCommit {
    lines: Vec<serde_json::Value>,
}

impl NdjsonCommit {
    /// Start a commit. `parent_commit` is the branch head the commit must
    /// apply on top of; the Hub answers `412` when the branch has moved.
    pub(crate) fn new(
        summary: &str,
        description: Option<&str>,
        parent_commit: Option<&str>,
    ) -> Self {
        let mut header = serde_json::json!({ "summary": summary });
        if let Some(description) = description {
            header["description"] = serde_json::Value::String(description.to_string());
        }
        if let Some(parent) = parent_commit {
            header["parentCommit"] = serde_json::Value::String(parent.to_string());
        }
        Self {
            lines: vec![serde_json::json!({ "key": "header", "value": header })],
        }
    }

    /// Add or replace a regular file with `content`, carried inline as
    /// standard base64 (the Hub's default encoding is UTF-8 text).
    pub(crate) fn file(mut self, path: &str, content: &[u8]) -> Self {
        self.lines.push(serde_json::json!({
            "key": "file",
            "value": {
                "path": path,
                "content": base64::engine::general_purpose::STANDARD.encode(content),
                "encoding": "base64",
            }
        }));
        self
    }

    /// Add or replace a file whose content is already in the repository's LFS
    /// store: the line names the object by its sha256 `oid` and `size` and
    /// carries no bytes.
    pub(crate) fn lfs_file(mut self, path: &str, oid: &str, size: u64) -> Self {
        self.lines.push(serde_json::json!({
            "key": "lfsFile",
            "value": {
                "path": path,
                "algo": "sha256",
                "oid": oid,
                "size": size,
            }
        }));
        self
    }

    /// Move the file at `old_path` to `path`, content unchanged: a `file`
    /// line with `oldPath` and no `content`. A `content` key beside
    /// `oldPath` replaces the content, so this line is never spelled through
    /// [`Self::file`]. The Hub moves a regular file and an LFS file alike,
    /// and refuses the line when a file is at `path`, unless a
    /// [`Self::deleted_file`] line for `path` precedes it.
    pub(crate) fn renamed_file(mut self, path: &str, old_path: &str) -> Self {
        self.lines.push(serde_json::json!({
            "key": "file",
            "value": {
                "path": path,
                "oldPath": old_path,
            }
        }));
        self
    }

    /// Delete the file at `path`.
    pub(crate) fn deleted_file(mut self, path: &str) -> Self {
        self.lines.push(serde_json::json!({
            "key": "deletedFile",
            "value": { "path": path }
        }));
        self
    }

    /// The request body: one JSON document per line, each newline-terminated.
    pub(crate) fn into_body(self) -> Vec<u8> {
        let mut body = Vec::new();
        for line in &self.lines {
            body.extend_from_slice(line.to_string().as_bytes());
            body.push(b'\n');
        }
        body
    }
}

/// The git blob object id of `content`: the SHA-1 of `blob <len>\0` followed
/// by the bytes. It is the `oid` the Hub reports for a regular file, so a
/// write can recognise its own content in a later lookup.
pub(crate) fn git_blob_oid(content: &[u8]) -> String {
    let mut hasher = sha1::Sha1::new();
    hasher.update(format!("blob {}\0", content.len()).as_bytes());
    hasher.update(content);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Split a caller's message into the commit `summary` (its first line) and
/// `description` (the rest); a missing or blank first line takes
/// `default_summary`, so the header always names the change.
pub(crate) fn commit_message(
    message: Option<&str>,
    default_summary: &str,
) -> (String, Option<String>) {
    let Some(message) = message else {
        return (default_summary.to_string(), None);
    };
    let (first, rest) = match message.split_once('\n') {
        Some((first, rest)) => (first, rest),
        None => (message, ""),
    };
    let summary = first.trim();
    let summary = if summary.is_empty() {
        default_summary.to_string()
    } else {
        summary.to_string()
    };
    let description = rest.trim();
    let description = (!description.is_empty()).then(|| description.to_string());
    (summary, description)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn repo_config() -> HfConnectionConfig {
        let mut config = HashMap::new();
        config.insert(
            "repo_id".into(),
            ovstorage_plugin::ConfigValue::String("acme/demo".into()),
        );
        crate::__test_only_parse_config(&config).unwrap()
    }

    fn lines(body: &[u8]) -> Vec<serde_json::Value> {
        let text = std::str::from_utf8(body).unwrap();
        assert!(text.ends_with('\n'), "every line is newline-terminated");
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn commit_urls_name_the_revision_under_the_api_family() {
        let config = repo_config();
        assert_eq!(
            preupload_url(&config, "main"),
            "https://huggingface.co/api/models/acme/demo/preupload/main"
        );
        assert_eq!(
            commit_url(&config, "refs/pr/1"),
            "https://huggingface.co/api/models/acme/demo/commit/refs%2Fpr%2F1"
        );
    }

    #[test]
    fn preupload_body_carries_path_size_and_a_base64_sample() {
        let body = preupload_body("dir/a.bin", 7, b"abc");
        assert_eq!(
            body,
            serde_json::json!({ "files": [{ "path": "dir/a.bin", "size": 7, "sample": "YWJj" }] })
        );
    }

    #[test]
    fn a_file_commit_is_a_header_line_then_a_base64_file_line() {
        let body = NdjsonCommit::new("Upload a.txt", Some("details"), Some("abc123"))
            .file("a.txt", b"hello")
            .into_body();
        let lines = lines(&body);
        assert_eq!(
            lines,
            vec![
                serde_json::json!({ "key": "header", "value": {
                    "summary": "Upload a.txt", "description": "details", "parentCommit": "abc123"
                } }),
                serde_json::json!({ "key": "file", "value": {
                    "path": "a.txt", "content": "aGVsbG8=", "encoding": "base64"
                } }),
            ]
        );
    }

    /// An LFS commit line names the uploaded object by path, algorithm,
    /// sha256 and size, and carries no content.
    #[test]
    fn an_lfs_file_commit_names_the_object_instead_of_carrying_bytes() {
        let oid = "ab".repeat(32);
        let body = NdjsonCommit::new("Upload model.bin", None, None)
            .lfs_file("model.bin", &oid, 10)
            .into_body();
        let lines = lines(&body);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[1],
            serde_json::json!({ "key": "lfsFile", "value": {
                "path": "model.bin", "algo": "sha256", "oid": oid, "size": 10
            } })
        );
    }

    #[test]
    fn an_overwrite_header_omits_parent_commit_and_description() {
        let body = NdjsonCommit::new("Delete a.txt", None, None)
            .deleted_file("a.txt")
            .into_body();
        let lines = lines(&body);
        assert_eq!(
            lines[0],
            serde_json::json!({ "key": "header", "value": { "summary": "Delete a.txt" } })
        );
        assert_eq!(
            lines[1],
            serde_json::json!({ "key": "deletedFile", "value": { "path": "a.txt" } })
        );
    }

    /// The refusal's body as the Hub sends it for `path` on `main`: one
    /// `error` key, two spaces before `Offending`, three before the path.
    fn binary_refusal_body(path: &str) -> Vec<u8> {
        serde_json::json!({ "error": format!(
            "Your push was rejected because it contains binary files. Please use \
             https://huggingface.co/docs/hub/xet to store binary files. See also: \
             https://huggingface.co/docs/hub/xet/using-xet-storage#git  Offending files:   \
             - {path} (ref: refs/heads/main)"
        ) })
        .to_string()
        .into_bytes()
    }

    /// The same text as the `x-error-message` header carries it, whitespace
    /// collapsed to single spaces.
    fn binary_refusal_headers(path: &str) -> reqwest::header::HeaderMap {
        error_message_header(&format!(
            "Your push was rejected because it contains binary files. Please use \
             https://huggingface.co/docs/hub/xet to store binary files. See also: \
             https://huggingface.co/docs/hub/xet/using-xet-storage#git Offending files: \
             - {path} (ref: refs/heads/main)"
        ))
    }

    fn error_message_header(message: &str) -> reqwest::header::HeaderMap {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-error-message", message.parse().unwrap());
        headers
    }

    /// Either carrier of the refusal's text is enough: the header alone, the
    /// body alone, and both together.
    #[test]
    fn the_binary_refusal_is_recognised_by_its_opening_words_in_the_header_or_the_body() {
        let none = reqwest::header::HeaderMap::new();
        let headers = binary_refusal_headers("data/t.dat");
        let body = binary_refusal_body("data/t.dat");
        assert!(is_binary_refusal(&headers, b""));
        assert!(is_binary_refusal(&none, &body));
        assert!(is_binary_refusal(&headers, &body));
        // A header the body's reader cannot back up, and the reverse.
        assert!(is_binary_refusal(&headers, b"not json"));
        assert!(is_binary_refusal(
            &error_message_header("some other words"),
            &body
        ));
    }

    /// The Hub's other `400` commit answers have the same shape, a body of
    /// one `error` key beside an `x-error-message` header, and other text.
    /// The words are matched only where the text opens: a refusal that
    /// names them later, as a path it echoes would, is not this one.
    #[test]
    fn other_commit_refusals_and_text_naming_the_words_later_are_not_the_binary_refusal() {
        let none = reqwest::header::HeaderMap::new();
        for (header, error) in [
            (
                "* Invalid input: expected string, received undefined * at value.summary",
                "\u{2716} Invalid input: expected string, received undefined\n  \u{2192} at \
                 value.summary",
            ),
            (
                "`content` is required if `oldPath` is not set",
                "`content` is required if `oldPath` is not set",
            ),
            (
                "* Invalid discriminator value. Expected 'file' | 'deletedEntry' | \
                 'deletedFile' | 'deletedFolder' | 'lfsFile' * at key",
                "\u{2716} Invalid discriminator value. Expected 'file' | 'deletedEntry' | \
                 'deletedFile' | 'deletedFolder' | 'lfsFile'\n  \u{2192} at key",
            ),
            (
                "Invalid file path: Your push was rejected because it contains binary files",
                "Invalid file path: Your push was rejected because it contains binary files",
            ),
        ] {
            let body = serde_json::json!({ "error": error }).to_string();
            assert!(
                !is_binary_refusal(&error_message_header(header), body.as_bytes()),
                "{error}"
            );
        }
        assert!(!is_binary_refusal(
            &none,
            b"Your push was rejected because it contains binary files"
        ));
        assert!(!is_binary_refusal(&none, b""));
        // An `error` that is not a string is not read as text.
        assert!(!is_binary_refusal(&none, br#"{"error":{"message":"x"}}"#));
    }

    /// The rename line is a `file` line with exactly `path` and `oldPath`:
    /// a `content` or `encoding` key beside them would replace the content.
    /// Lines keep the order they were added in, which the Hub applies them
    /// in: the `deletedFile` line for an occupied destination stays ahead
    /// of the rename line.
    #[test]
    fn a_rename_line_names_the_old_path_and_carries_no_content() {
        let body = NdjsonCommit::new("Rename a.txt to b.txt", None, Some("abc123"))
            .renamed_file("b.txt", "a.txt")
            .into_body();
        let renamed = lines(&body);
        assert_eq!(renamed.len(), 2);
        assert_eq!(
            renamed[1],
            serde_json::json!({ "key": "file", "value": { "path": "b.txt", "oldPath": "a.txt" } })
        );
        let value = renamed[1]["value"].as_object().unwrap();
        let mut keys: Vec<&str> = value.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["oldPath", "path"]);

        let body = NdjsonCommit::new("Rename a.txt to b.txt", None, Some("abc123"))
            .deleted_file("b.txt")
            .renamed_file("b.txt", "a.txt")
            .into_body();
        let replaced = lines(&body);
        assert_eq!(
            replaced[1..],
            [
                serde_json::json!({ "key": "deletedFile", "value": { "path": "b.txt" } }),
                serde_json::json!({ "key": "file", "value": {
                    "path": "b.txt", "oldPath": "a.txt"
                } }),
            ]
        );
    }

    /// The missing-object refusal as the Hub sends it for `path`: the same
    /// sentence in the header and in the body's `error` string.
    fn lfs_object_missing_text(path: &str) -> String {
        format!(
            "Your push was rejected because an LFS pointer pointed to a file that does not \
             exist. For instance, this can happen if you used git push --no-verify to push \
             your changes. Offending file: - {path}"
        )
    }

    /// The occupied-path refusal as the Hub sends it for `path`.
    fn path_occupied_text(path: &str) -> String {
        format!("A file or folder with the name \"{path}\" already exists")
    }

    fn error_body(error: &str) -> Vec<u8> {
        serde_json::json!({ "error": error })
            .to_string()
            .into_bytes()
    }

    /// Either carrier of the missing-object words is enough, and they are
    /// read only where the text opens. The binary refusal opens with the
    /// same four words and is not this one, nor the reverse.
    #[test]
    fn the_missing_lfs_object_refusal_is_recognised_by_its_opening_words() {
        let none = reqwest::header::HeaderMap::new();
        let text = lfs_object_missing_text("out/sub/b.bin");
        let headers = error_message_header(&text);
        let body = error_body(&text);
        assert!(is_missing_lfs_object_refusal(&headers, b""));
        assert!(is_missing_lfs_object_refusal(&none, &body));
        assert!(is_missing_lfs_object_refusal(&headers, &body));
        assert!(!is_missing_lfs_object_refusal(&none, b""));
        assert!(!is_missing_lfs_object_refusal(&none, text.as_bytes()));
        let later = format!("Invalid file path: {text}");
        assert!(!is_missing_lfs_object_refusal(
            &error_message_header(&later),
            &error_body(&later)
        ));

        let binary_headers = binary_refusal_headers("out/sub/b.bin");
        let binary_body = binary_refusal_body("out/sub/b.bin");
        assert!(!is_missing_lfs_object_refusal(
            &binary_headers,
            &binary_body
        ));
        assert!(!is_binary_refusal(&headers, &body));
    }

    /// The occupied-path refusal is its opening and its closing words
    /// together, in the header or in the body. Text that only opens with
    /// the words, only ends with them, or names them in the middle is some
    /// other answer, and so are the two `400` refusals.
    #[test]
    fn the_occupied_path_refusal_is_recognised_by_its_opening_and_closing_words() {
        let none = reqwest::header::HeaderMap::new();
        let text = path_occupied_text("out/sub/b.bin");
        let headers = error_message_header(&text);
        let body = error_body(&text);
        assert!(is_path_occupied_refusal(&headers, b""));
        assert!(is_path_occupied_refusal(&none, &body));
        assert!(is_path_occupied_refusal(&headers, &body));
        assert!(is_path_occupied_refusal(&headers, b"not json"));

        for other in [
            "A file or folder with the name \"out/sub/b.bin\" is locked",
            "Conflict: \"out/sub/b.bin\" already exists",
            "Refused: A file or folder with the name \"out/sub/b.bin\" already exists, sorry",
            "A file or folder with the name",
            "already exists",
            "Conflict: something else",
            "",
        ] {
            assert!(
                !is_path_occupied_refusal(&error_message_header(other), &error_body(other)),
                "{other}"
            );
        }
        assert!(!is_path_occupied_refusal(&none, b""));
        assert!(!is_path_occupied_refusal(&none, text.as_bytes()));

        let missing = lfs_object_missing_text("out/sub/b.bin");
        assert!(!is_path_occupied_refusal(
            &error_message_header(&missing),
            &error_body(&missing)
        ));
        assert!(!is_path_occupied_refusal(
            &binary_refusal_headers("out/sub/b.bin"),
            &binary_refusal_body("out/sub/b.bin")
        ));
        assert!(!is_binary_refusal(&headers, &body));
        assert!(!is_missing_lfs_object_refusal(&headers, &body));
    }

    /// The Hub's other `400` commit answers, in the shapes it sends them:
    /// a path it will not take, a branch a tag shadows, and a push hook's
    /// crash output, whose body carries escape sequences and newlines and
    /// whose header carries the same text flattened. None of the three
    /// predicates reads any of them as its refusal, from the header alone,
    /// the body alone, or both.
    #[test]
    fn no_refusal_predicate_matches_the_other_recorded_400s() {
        let none = reqwest::header::HeaderMap::new();
        let rule = "-".repeat(73);
        let hook_header = format!(
            "[31m{rule} Unexpected internal error hook: check-file-count. (Request ID: \
             Root=1-0-0) {rule} [0m"
        );
        let hook_body = format!(
            "\u{1b}[31m{rule}\nUnexpected internal error hook: check-file-count. (Request ID: \
             Root=1-0-0)\n{rule}\u{1b}[0m\n"
        );
        for (header, error) in [
            ("Invalid file change", "Invalid file change"),
            (
                "Invalid file name: .git/x/b.bin",
                "Invalid file name: .git/x/b.bin",
            ),
            (
                "You cannot commit to this branch because a tag with the same name exists",
                "You cannot commit to this branch because a tag with the same name exists",
            ),
            (hook_header.as_str(), hook_body.as_str()),
        ] {
            let headers = error_message_header(header);
            let body = error_body(error);
            for (headers, body) in [
                (&headers, &b""[..]),
                (&none, body.as_slice()),
                (&headers, body.as_slice()),
            ] {
                assert!(!is_binary_refusal(headers, body), "{header}");
                assert!(!is_missing_lfs_object_refusal(headers, body), "{header}");
                assert!(!is_path_occupied_refusal(headers, body), "{header}");
            }
        }
    }

    #[test]
    fn git_blob_oid_matches_git_hash_object() {
        // `printf 'hello\n' | git hash-object --stdin`
        assert_eq!(
            git_blob_oid(b"hello\n"),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
        // The empty blob.
        assert_eq!(
            git_blob_oid(b""),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
    }

    #[test]
    fn the_first_message_line_is_the_summary_and_the_rest_the_description() {
        assert_eq!(
            commit_message(Some("Add weights\n\nTrained on v2.\n"), "default"),
            ("Add weights".into(), Some("Trained on v2.".into()))
        );
        assert_eq!(
            commit_message(Some("one line"), "default"),
            ("one line".into(), None)
        );
        assert_eq!(
            commit_message(Some("\n\nbody only"), "default"),
            ("default".into(), Some("body only".into()))
        );
        assert_eq!(commit_message(None, "default"), ("default".into(), None));
        assert_eq!(
            commit_message(Some("   "), "default"),
            ("default".into(), None)
        );
    }
}
