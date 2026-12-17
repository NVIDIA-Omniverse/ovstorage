// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Git LFS endpoints: the batch URL, the batch request and answer models, the
//! multipart plan read from an upload action's header map, and the completion
//! and verify bodies. Only repositories take LFS objects; a Storage Bucket
//! has no git history.
//!
//! The batch answer carries, per object, an `upload` action (and sometimes a
//! `verify` action) whose `href` is the target of the upload and whose
//! `header` map doubles as the multipart plan: a string-valued `chunk_size`
//! key beside all-digit keys whose values are the part URLs, each key a
//! decimal part number the Hub zero-pads to five digits (`00001`). The wire
//! types here read that map for the plan and nothing else; the backend never
//! forwards its entries as HTTP headers.

use std::collections::HashMap;

use ovstorage_plugin::{Error, ErrorCode, Result};
use serde::{Deserialize, Serialize};

use crate::HfConnectionConfig;

/// The `Accept` and `Content-Type` of every LFS batch, completion and verify
/// request.
pub(crate) const LFS_CONTENT_TYPE: &str = "application/vnd.git-lfs+json";

/// The transfer adapters this plugin speaks, in the order the batch request
/// lists them.
const LFS_TRANSFERS: [&str; 2] = ["basic", "multipart"];

/// `POST` — the LFS batch endpoint of the connection's repository, under the
/// repository's `.git` path with the prefix the content `resolve` URL uses.
pub(crate) fn lfs_batch_url(config: &HfConnectionConfig) -> String {
    format!(
        "{}/{}{}.git/info/lfs/objects/batch",
        config.endpoint,
        config.repo_type.resolve_prefix(),
        config.repo_id
    )
}

/// The LFS batch request for one object about to be uploaded onto a ref.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct LfsBatchRequest {
    operation: &'static str,
    transfers: [&'static str; 2],
    objects: Vec<LfsBatchObject>,
    hash_algo: &'static str,
    #[serde(rename = "ref")]
    reference: LfsRef,
}

/// One object named in a batch request: its sha256 hex and byte size.
#[derive(Clone, Debug, Serialize)]
struct LfsBatchObject {
    oid: String,
    size: u64,
}

/// The ref a batch request uploads for.
#[derive(Clone, Debug, Serialize)]
struct LfsRef {
    name: String,
}

/// The batch request for one upload: operation `upload`, the `basic` and
/// `multipart` transfers, the single object, `sha256` as the hash algorithm
/// and `revision` as the ref.
pub(crate) fn lfs_batch_body(oid: &str, size: u64, revision: &str) -> LfsBatchRequest {
    LfsBatchRequest {
        operation: "upload",
        transfers: LFS_TRANSFERS,
        objects: vec![LfsBatchObject {
            oid: oid.to_string(),
            size,
        }],
        hash_algo: "sha256",
        reference: LfsRef {
            name: revision.to_string(),
        },
    }
}

/// The batch answer. Tolerant of absent fields at the wire, so a Hub schema
/// change is read before it is judged; the backend refuses a missing object
/// and reads absent `actions` as the store already holding the bytes.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct LfsBatchResponse {
    #[serde(default)]
    pub(crate) objects: Vec<LfsObject>,
}

/// One object of a batch answer. `actions` absent means the store already
/// holds the object; `error` present means the store refuses it.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct LfsObject {
    #[serde(default)]
    pub(crate) oid: Option<String>,
    #[serde(default)]
    pub(crate) actions: Option<LfsActions>,
    #[serde(default)]
    pub(crate) error: Option<LfsObjectError>,
}

/// The actions a batch answer offers for one object.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct LfsActions {
    #[serde(default)]
    pub(crate) upload: Option<LfsAction>,
    #[serde(default)]
    pub(crate) verify: Option<LfsAction>,
}

/// One action: the URL to send to, and a map of string entries that for an
/// `upload` action may spell a multipart plan (see [`multipart_plan`]). The
/// map's values arrive as JSON strings, `chunk_size` included.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct LfsAction {
    #[serde(default)]
    pub(crate) href: Option<String>,
    #[serde(default)]
    pub(crate) header: HashMap<String, String>,
}

/// The per-object refusal of a batch answer. Only the numeric `code` is
/// read; the `message` is provider text and never reaches a caller.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct LfsObjectError {
    #[serde(default)]
    pub(crate) code: Option<i64>,
}

/// A multipart upload as the batch answer spelled it: `chunk_size` bytes per
/// part, and one URL per part in part order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MultipartPlan {
    pub(crate) chunk_size: u64,
    pub(crate) part_urls: Vec<String>,
}

/// Read the multipart plan from an upload action's `header` map, for an
/// object of `size` bytes. `None` when the map carries no `chunk_size`: the
/// upload is then one `PUT` of the whole object. A plan is followed only when
/// it is whole: `chunk_size` is a positive integer and the all-digit keys,
/// read as decimal part numbers whatever their zero padding, are exactly
/// `1..=N`, each once, for `N = ceil(size / chunk_size)`; a gap, an extra or
/// a missing part, a duplicate number or an unreadable chunk size is refused
/// before any byte is sent.
pub(crate) fn multipart_plan(
    header: &HashMap<String, String>,
    size: u64,
) -> Result<Option<MultipartPlan>> {
    let Some(chunk_size) = header.get("chunk_size") else {
        return Ok(None);
    };
    let chunk_size = chunk_size
        .parse::<u64>()
        .ok()
        .filter(|chunk_size| *chunk_size > 0)
        .ok_or_else(unfollowable_plan)?;
    let parts = size.div_ceil(chunk_size);
    let mut numbered = header
        .iter()
        .filter(|(key, _)| !key.is_empty() && key.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|(key, url)| key.parse::<u64>().map(|number| (number, url.as_str())))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| unfollowable_plan())?;
    numbered.sort_unstable_by_key(|(number, _)| *number);
    let whole = parts > 0
        && numbered.len() as u64 == parts
        && numbered
            .iter()
            .zip(1u64..)
            .all(|((number, _), expected)| *number == expected);
    if !whole {
        return Err(unfollowable_plan());
    }
    Ok(Some(MultipartPlan {
        chunk_size,
        part_urls: numbered
            .into_iter()
            .map(|(_, url)| url.to_string())
            .collect(),
    }))
}

/// The refusal for a multipart plan this plugin cannot follow whole. Nothing
/// has been sent when it is raised.
fn unfollowable_plan() -> Error {
    Error::new(
        ErrorCode::Internal,
        "Hugging Face LFS batch answered a multipart plan this plugin cannot follow",
    )
}

/// The multipart completion body: the object's sha256 and, per part in part
/// order, its 1-based number and the `ETag` its upload answered, verbatim.
pub(crate) fn lfs_completion_body(oid: &str, etags: &[String]) -> serde_json::Value {
    let parts: Vec<serde_json::Value> = etags
        .iter()
        .zip(1u32..)
        .map(|(etag, number)| serde_json::json!({ "partNumber": number, "etag": etag }))
        .collect();
    serde_json::json!({ "oid": oid, "parts": parts })
}

/// The verify body: the object's sha256 and size.
pub(crate) fn lfs_verify_body(oid: &str, size: u64) -> serde_json::Value {
    serde_json::json!({ "oid": oid, "size": size })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(repo_type: Option<&str>) -> HfConnectionConfig {
        let mut config = HashMap::new();
        config.insert(
            "repo_id".into(),
            ovstorage_plugin::ConfigValue::String("acme/demo".into()),
        );
        if let Some(repo_type) = repo_type {
            config.insert(
                "repo_type".into(),
                ovstorage_plugin::ConfigValue::String(repo_type.into()),
            );
        }
        crate::__test_only_parse_config(&config).unwrap()
    }

    fn header(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn sha256_fixture() -> String {
        "ab".repeat(32)
    }

    /// The batch URL sits under the repository's `.git` path with the same
    /// prefix the content `resolve` URL uses: none for a model, the plural
    /// for a dataset or a space.
    #[test]
    fn the_batch_url_follows_the_resolve_prefix_of_each_repo_type() {
        assert_eq!(
            lfs_batch_url(&config(None)),
            "https://huggingface.co/acme/demo.git/info/lfs/objects/batch"
        );
        assert_eq!(
            lfs_batch_url(&config(Some("dataset"))),
            "https://huggingface.co/datasets/acme/demo.git/info/lfs/objects/batch"
        );
        assert_eq!(
            lfs_batch_url(&config(Some("space"))),
            "https://huggingface.co/spaces/acme/demo.git/info/lfs/objects/batch"
        );
    }

    /// The batch request names the upload operation, exactly the `basic` and
    /// `multipart` transfers (never `xet`), the one object by sha256 and
    /// size, the hash algorithm, and the revision as the ref.
    #[test]
    fn the_batch_body_lists_basic_and_multipart_and_never_xet() {
        let oid = sha256_fixture();
        let body = serde_json::to_value(lfs_batch_body(&oid, 10, "main")).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "operation": "upload",
                "transfers": ["basic", "multipart"],
                "objects": [{ "oid": oid, "size": 10 }],
                "hash_algo": "sha256",
                "ref": { "name": "main" },
            })
        );
    }

    /// A batch answer is read whether an object carries actions, no actions
    /// (already present) or an error; absent fields are absent, never a
    /// decode failure.
    #[test]
    fn a_batch_answer_is_read_with_absent_actions_or_an_error() {
        let answer: LfsBatchResponse = serde_json::from_value(serde_json::json!({
            "transfer": "basic",
            "objects": [
                { "oid": "a", "size": 1 },
                { "oid": "b", "size": 2, "error": { "code": 422, "message": "SECRET" } },
                { "oid": "c", "size": 3, "actions": {
                    "upload": { "href": "https://store.example/c", "header": { "chunk_size": "4", "1": "u1" }, "expires_in": 900 },
                    "verify": { "href": "https://huggingface.co/verify" }
                } },
            ]
        }))
        .unwrap();
        assert_eq!(answer.objects.len(), 3);
        assert!(answer.objects[0].actions.is_none() && answer.objects[0].error.is_none());
        assert_eq!(
            answer.objects[1]
                .error
                .as_ref()
                .and_then(|error| error.code),
            Some(422)
        );
        let actions = answer.objects[2].actions.as_ref().unwrap();
        let upload = actions.upload.as_ref().unwrap();
        assert_eq!(upload.href.as_deref(), Some("https://store.example/c"));
        assert_eq!(
            upload.header.get("chunk_size").map(String::as_str),
            Some("4")
        );
        assert!(actions.verify.as_ref().unwrap().header.is_empty());
        let empty: LfsBatchResponse = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(empty.objects.is_empty());
    }

    /// A header map without `chunk_size` is a single-part upload, whatever
    /// else it carries.
    #[test]
    fn a_header_without_chunk_size_is_a_basic_upload() {
        assert_eq!(multipart_plan(&HashMap::new(), 10).unwrap(), None);
        assert_eq!(
            multipart_plan(&header(&[("1", "u1"), ("x-amz-meta", "v")]), 10).unwrap(),
            None
        );
    }

    /// A plan is followed when `chunk_size` arrives as a string and the
    /// part numbers are exactly `1..=N`; the part URLs come out in part
    /// order whatever order the map holds them in, and keys that are not
    /// numbers are ignored.
    #[test]
    fn a_whole_multipart_plan_is_read_in_part_order() {
        let plan = multipart_plan(
            &header(&[
                ("3", "u3"),
                ("chunk_size", "4"),
                ("1", "u1"),
                ("x-extra", "ignored"),
                ("2", "u2"),
            ]),
            10,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            plan,
            MultipartPlan {
                chunk_size: 4,
                part_urls: vec!["u1".into(), "u2".into(), "u3".into()],
            }
        );
        // An exact multiple needs no partial last part.
        let exact = multipart_plan(&header(&[("chunk_size", "5"), ("1", "a"), ("2", "b")]), 10)
            .unwrap()
            .unwrap();
        assert_eq!(exact.part_urls.len(), 2);
    }

    /// The Hub spells each part number as five zero-padded digits beside a
    /// `chunk_size` of `16000000`: two parts for 20 MiB and for one byte
    /// past the chunk size, twenty for 300 MiB, one for exactly the chunk
    /// size. The URLs come out in part order whatever order the map holds
    /// the keys in.
    #[test]
    fn a_zero_padded_plan_is_read_in_part_order() {
        let two = header(&[("chunk_size", "16000000"), ("00002", "u2"), ("00001", "u1")]);
        for size in [20_971_520, 16_000_001] {
            assert_eq!(
                multipart_plan(&two, size).unwrap(),
                Some(MultipartPlan {
                    chunk_size: 16_000_000,
                    part_urls: vec!["u1".into(), "u2".into()],
                }),
                "{size}"
            );
        }

        let keys: Vec<(String, String)> = (1..=20u32)
            .rev()
            .map(|number| (format!("{number:05}"), format!("u{number}")))
            .collect();
        let mut twenty: Vec<(&str, &str)> = keys
            .iter()
            .map(|(key, url)| (key.as_str(), url.as_str()))
            .collect();
        twenty.push(("chunk_size", "16000000"));
        let plan = multipart_plan(&header(&twenty), 314_572_800)
            .unwrap()
            .unwrap();
        assert_eq!(plan.chunk_size, 16_000_000);
        assert_eq!(
            plan.part_urls,
            (1..=20u32)
                .map(|number| format!("u{number}"))
                .collect::<Vec<_>>()
        );

        let one = multipart_plan(
            &header(&[("chunk_size", "16000000"), ("00001", "u1")]),
            16_000_000,
        )
        .unwrap()
        .unwrap();
        assert_eq!(one.part_urls, vec!["u1".to_string()]);
    }

    /// A key is its decimal value: leading zeros are not significant, so a
    /// padded key and an unpadded one naming different parts make one plan.
    #[test]
    fn part_keys_are_decimal_numbers_whatever_their_padding() {
        let plan = multipart_plan(
            &header(&[("chunk_size", "4"), ("00001", "u1"), ("2", "u2")]),
            8,
        )
        .unwrap()
        .unwrap();
        assert_eq!(plan.part_urls, vec!["u1".to_string(), "u2".to_string()]);
    }

    /// A plan with a gap, an extra part, too few parts, a duplicate number,
    /// a zero part, a number past what a part count can be, or a zero or
    /// non-numeric chunk size is refused as one this plugin cannot follow,
    /// before any byte is sent, in the Hub's zero-padded spelling as in the
    /// unpadded one.
    #[test]
    fn a_plan_this_plugin_cannot_follow_whole_is_refused() {
        let refused = |entries: &[(&str, &str)]| {
            let error = multipart_plan(&header(entries), 10).unwrap_err();
            assert_eq!(error.code(), ErrorCode::Internal);
            assert_eq!(
                error.message(),
                "Hugging Face LFS batch answered a multipart plan this plugin cannot follow"
            );
        };
        // A gap: parts 1 and 3 for a plan of three.
        refused(&[("chunk_size", "4"), ("1", "u1"), ("3", "u3")]);
        // An extra part past the count the size needs.
        refused(&[
            ("chunk_size", "4"),
            ("1", "u1"),
            ("2", "u2"),
            ("3", "u3"),
            ("4", "u4"),
        ]);
        // Too few parts.
        refused(&[("chunk_size", "4"), ("1", "u1"), ("2", "u2")]);
        // A duplicate number spelled two ways.
        refused(&[("chunk_size", "4"), ("1", "u1"), ("01", "u1b"), ("3", "u3")]);
        // One number spelled padded and unpadded.
        refused(&[
            ("chunk_size", "4"),
            ("00001", "u1"),
            ("1", "u1b"),
            ("00003", "u3"),
        ]);
        // A padded gap.
        refused(&[("chunk_size", "4"), ("00001", "u1"), ("00003", "u3")]);
        // A zero part.
        refused(&[
            ("chunk_size", "4"),
            ("00000", "u0"),
            ("00001", "u1"),
            ("00002", "u2"),
        ]);
        // A number past a u64.
        refused(&[
            ("chunk_size", "4"),
            ("00001", "u1"),
            ("00002", "u2"),
            ("99999999999999999999999", "u3"),
        ]);
        // Too few padded parts.
        refused(&[("chunk_size", "4"), ("00001", "u1"), ("00002", "u2")]);
        // Chunk sizes this plugin cannot slice by.
        refused(&[("chunk_size", "0"), ("1", "u1")]);
        refused(&[("chunk_size", "four"), ("1", "u1")]);
        refused(&[("chunk_size", "-4"), ("1", "u1")]);
    }

    /// The completion body numbers parts from 1 and carries each `ETag` as
    /// the store answered it, quotes included; the verify body names the
    /// object by sha256 and size.
    #[test]
    fn completion_and_verify_bodies_name_the_object() {
        let oid = sha256_fixture();
        let etags = vec!["\"e1\"".to_string(), "\"e2\"".to_string()];
        assert_eq!(
            lfs_completion_body(&oid, &etags),
            serde_json::json!({
                "oid": oid,
                "parts": [
                    { "partNumber": 1, "etag": "\"e1\"" },
                    { "partNumber": 2, "etag": "\"e2\"" },
                ],
            })
        );
        assert_eq!(
            lfs_verify_body(&oid, 10),
            serde_json::json!({ "oid": oid, "size": 10 })
        );
    }
}
