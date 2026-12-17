// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The events of the Hub's bucket change feed: decoding a frame into one of
//! them, and mapping one change entry onto a [`BackendChangeEvent`].

use std::time::SystemTime;

use ovstorage_plugin::*;
use serde_json::Value;

use super::WATCH_LOG_TARGET;
use super::sse::SseFrame;
use crate::parse::parse_rfc3339;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FeedOp {
    Add,
    Update,
    Delete,
}

/// What a change entry says about the object's mtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FeedMtime {
    /// The entry does not name one.
    Absent,
    /// The entry carries an explicit `null`: the mtime was cleared, and the
    /// object now lists with its upload time.
    Cleared,
    At(String),
}

/// One entry of a `changes` frame, holding only what the Hub sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FeedChange {
    pub(crate) path: String,
    pub(crate) op: FeedOp,
    pub(crate) size: Option<u64>,
    pub(crate) xet_hash: Option<String>,
    pub(crate) uploaded_at: Option<String>,
    pub(crate) mtime: FeedMtime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FeedEvent {
    /// The stream is live from here. The cursor is optional on the wire.
    Ready { cursor: Option<String> },
    /// A batch of changes and the cursor that follows them. `unknown` says
    /// the frame held at least one entry this plugin cannot classify; the
    /// readable entries are kept.
    Changes {
        cursor: String,
        changes: Vec<FeedChange>,
        unknown: bool,
    },
    /// The Hub refused the resume point.
    Reset,
    /// The Hub is about to end the stream.
    Reconnect,
    /// An event name this plugin does not know.
    Ignored,
}

/// A frame the plugin cannot read. The text names the classification,
/// position and length of the failure and never the frame's content.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unreadable(pub(crate) String);

pub(crate) fn decode(frame: &SseFrame) -> std::result::Result<FeedEvent, Unreadable> {
    match frame.event.as_str() {
        "ready" => {
            let cursor = serde_json::from_slice::<Value>(&frame.data)
                .ok()
                .and_then(|value| match value.get("cursor") {
                    Some(Value::String(cursor)) => Some(cursor.clone()),
                    _ => None,
                });
            Ok(FeedEvent::Ready { cursor })
        }
        "changes" => decode_changes(&frame.data),
        "reset" => Ok(FeedEvent::Reset),
        "reconnect" => Ok(FeedEvent::Reconnect),
        _ => Ok(FeedEvent::Ignored),
    }
}

fn decode_changes(data: &[u8]) -> std::result::Result<FeedEvent, Unreadable> {
    let value: Value = serde_json::from_slice(data).map_err(|error| {
        // serde's `Display` renders offending values verbatim, which would
        // echo server text; only the classification and position are kept.
        Unreadable(format!(
            "a changes frame is not JSON ({:?} at line {} column {}; frame length {})",
            error.classify(),
            error.line(),
            error.column(),
            data.len()
        ))
    })?;
    let shape = |what: &str| {
        Unreadable(format!(
            "a changes frame {what} (frame length {})",
            data.len()
        ))
    };
    let Value::Object(mut fields) = value else {
        return Err(shape("is not an object"));
    };
    let Some(Value::String(cursor)) = fields.remove("cursor") else {
        return Err(shape("carries no string cursor"));
    };
    let Some(Value::Array(entries)) = fields.remove("changes") else {
        return Err(shape("carries no array of changes"));
    };
    let mut changes = Vec::with_capacity(entries.len());
    let mut unknown = false;
    for entry in entries {
        match decode_change(entry) {
            Some(change) => changes.push(change),
            None => unknown = true,
        }
    }
    Ok(FeedEvent::Changes {
        cursor,
        changes,
        unknown,
    })
}

/// One entry, or `None` when it is not a change this plugin can classify.
fn decode_change(entry: Value) -> Option<FeedChange> {
    let Value::Object(mut fields) = entry else {
        return None;
    };
    let Some(Value::String(path)) = fields.remove("path") else {
        return None;
    };
    let op = match fields.remove("op") {
        Some(Value::String(op)) => match op.as_str() {
            "add" => FeedOp::Add,
            "update" => FeedOp::Update,
            "delete" => FeedOp::Delete,
            _ => return None,
        },
        _ => return None,
    };
    let size = match fields.remove("size") {
        None | Some(Value::Null) => None,
        Some(Value::Number(size)) => Some(size.as_u64()?),
        Some(_) => return None,
    };
    let mut text = |name: &str| match fields.remove(name) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(text)) => Some(Some(text)),
        Some(_) => None,
    };
    let xet_hash = text("xetHash")?;
    let uploaded_at = text("uploadedAt")?;
    let mtime = match fields.remove("mtime") {
        None => FeedMtime::Absent,
        Some(Value::Null) => FeedMtime::Cleared,
        Some(Value::String(at)) => FeedMtime::At(at),
        Some(_) => return None,
    };
    Some(FeedChange {
        path,
        op,
        size,
        xet_hash,
        uploaded_at,
        mtime,
    })
}

/// The event `change` is reported as, addressed under `address_root` the way
/// a listing addresses the same key. `None` when the path cannot be spelled
/// as an address or does not fall under the root; such an entry is skipped
/// with a warning, as a listing omits it.
pub(crate) fn change_event(
    address_root: &Url,
    change: &FeedChange,
    received_at: SystemTime,
) -> Option<BackendChangeEvent> {
    let address = match address::join_relative(address_root, &change.path) {
        Ok(address) if address::is_ancestor_or_self(address_root, &address) => address,
        _ => {
            tracing::warn!(
                target: WATCH_LOG_TARGET,
                plugin = "huggingface",
                path_length = change.path.len(),
                "huggingface: a changed path is not addressable under the bucket root; \
                 the change is skipped",
            );
            return None;
        }
    };
    let uploaded_at = change.uploaded_at.as_deref().and_then(parse_rfc3339);
    let at = uploaded_at.unwrap_or(received_at);
    let event = match change.op {
        FeedOp::Add => BackendChangeEvent::Object {
            address,
            kind: ChangeKind::Created,
            etag: change.xet_hash.clone(),
            version: None,
            size: change.size,
            // The listing's rule: the object's own mtime, else its upload
            // time.
            mtime: match &change.mtime {
                FeedMtime::At(at) => parse_rfc3339(at).or(uploaded_at),
                FeedMtime::Absent | FeedMtime::Cleared => uploaded_at,
            },
            at,
        },
        FeedOp::Update => BackendChangeEvent::Object {
            address,
            kind: ChangeKind::Modified,
            etag: change.xet_hash.clone(),
            version: None,
            size: change.size,
            // An update names only what changed, so an absent mtime says
            // nothing; a cleared one lists as the upload time.
            mtime: match &change.mtime {
                FeedMtime::At(at) => parse_rfc3339(at),
                FeedMtime::Cleared => uploaded_at,
                FeedMtime::Absent => None,
            },
            at,
        },
        FeedOp::Delete => BackendChangeEvent::Object {
            address,
            kind: ChangeKind::Deleted,
            etag: None,
            version: None,
            size: None,
            mtime: None,
            at: received_at,
        },
    };
    Some(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watch::sse::{SseParser, fixtures};
    use std::collections::VecDeque;
    use std::time::Duration;

    fn frame(event: &str, data: &str) -> SseFrame {
        SseFrame {
            event: event.into(),
            data: data.as_bytes().to_vec(),
        }
    }

    fn recorded(chunk: &str) -> Vec<SseFrame> {
        let mut parser = SseParser::new(1 << 20);
        let mut out = VecDeque::new();
        parser.push(chunk.as_bytes(), &mut out).unwrap();
        out.into()
    }

    fn changes(data: &str) -> (String, Vec<FeedChange>, bool) {
        match decode(&frame("changes", data)).expect("readable") {
            FeedEvent::Changes {
                cursor,
                changes,
                unknown,
            } => (cursor, changes, unknown),
            other => panic!("expected changes, got {other:?}"),
        }
    }

    fn root() -> Url {
        address::parse("hf://buckets/acme/demo/").unwrap()
    }

    fn received() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn at(text: &str) -> SystemTime {
        parse_rfc3339(text).unwrap()
    }

    fn object(
        event: BackendChangeEvent,
    ) -> (
        Url,
        ChangeKind,
        Option<String>,
        Option<u64>,
        Option<SystemTime>,
        SystemTime,
    ) {
        match event {
            BackendChangeEvent::Object {
                address,
                kind,
                etag,
                version,
                size,
                mtime,
                at,
            } => {
                assert_eq!(version, None, "a bucket keeps no versions");
                (address, kind, etag, size, mtime, at)
            }
            other => panic!("expected an object event, got {other:?}"),
        }
    }

    #[test]
    fn ready_with_and_without_a_cursor_decodes() {
        assert_eq!(
            decode(&frame("ready", "{\"cursor\":\"c0\"}")),
            Ok(FeedEvent::Ready {
                cursor: Some("c0".into())
            })
        );
        for payload in [
            "{}",
            "{\"cursor\":null}",
            "{\"cursor\":7}",
            "[]",
            "not json",
            "",
        ] {
            assert_eq!(
                decode(&frame("ready", payload)),
                Ok(FeedEvent::Ready { cursor: None }),
                "payload {payload:?}"
            );
        }
    }

    #[test]
    fn changes_needs_a_string_cursor_and_an_array() {
        let (cursor, entries, unknown) = changes("{\"cursor\":\"c1\",\"changes\":[]}");
        assert_eq!(cursor, "c1");
        assert!(entries.is_empty());
        assert!(!unknown);
        for payload in [
            "{\"changes\":[]}",
            "{\"cursor\":7,\"changes\":[]}",
            "{\"cursor\":\"c1\"}",
            "{\"cursor\":\"c1\",\"changes\":{}}",
            "[]",
            "{\"cursor\":\"c1\",\"changes\":[",
        ] {
            assert!(
                decode(&frame("changes", payload)).is_err(),
                "payload {payload:?}"
            );
        }
    }

    #[test]
    fn an_add_carries_size_hash_and_times() {
        let frames = recorded(fixtures::REPLAY_THEN_READY);
        let FeedEvent::Changes {
            cursor,
            changes,
            unknown,
        } = decode(&frames[0]).unwrap()
        else {
            panic!("expected changes");
        };
        assert_eq!(cursor, "6af7011300000171000000");
        assert!(!unknown);
        assert_eq!(
            changes,
            vec![FeedChange {
                path: "probe-h3-gates/g11/seed.txt".into(),
                op: FeedOp::Add,
                size: Some(9),
                xet_hash: Some(
                    "5823a70f3c477d069042ba02dd7b4f49e0b0d6bda27e4afb30e1843c54abc578".into()
                ),
                uploaded_at: Some("2026-11-13T12:22:43.209Z".into()),
                mtime: FeedMtime::At("2026-11-13T12:20:50.779Z".into()),
            }]
        );
        assert_eq!(
            decode(&frames[1]),
            Ok(FeedEvent::Ready {
                cursor: Some("6af7011300000171000000".into())
            })
        );
    }

    #[test]
    fn an_update_carries_only_the_fields_the_hub_sent() {
        let (_, entries, unknown) = changes(
            "{\"cursor\":\"c1\",\"changes\":[\
             {\"path\":\"a\",\"op\":\"update\",\"xetHash\":\"h\",\"uploadedAt\":\"2026-11-13T12:00:00.000Z\"},\
             {\"path\":\"b\",\"op\":\"update\",\"uploadedAt\":\"2026-11-13T12:00:01.000Z\"}]}",
        );
        assert!(!unknown);
        assert_eq!(
            entries,
            vec![
                FeedChange {
                    path: "a".into(),
                    op: FeedOp::Update,
                    size: None,
                    xet_hash: Some("h".into()),
                    uploaded_at: Some("2026-11-13T12:00:00.000Z".into()),
                    mtime: FeedMtime::Absent,
                },
                FeedChange {
                    path: "b".into(),
                    op: FeedOp::Update,
                    size: None,
                    xet_hash: None,
                    uploaded_at: Some("2026-11-13T12:00:01.000Z".into()),
                    mtime: FeedMtime::Absent,
                },
            ]
        );
    }

    #[test]
    fn a_null_mtime_reads_as_cleared_and_maps_to_uploaded_at() {
        let (_, entries, _) = changes(
            "{\"cursor\":\"c1\",\"changes\":[{\"path\":\"m.txt\",\"op\":\"update\",\
             \"uploadedAt\":\"2026-11-13T13:18:13.812Z\",\"mtime\":null}]}",
        );
        assert_eq!(entries[0].mtime, FeedMtime::Cleared);
        let (_, kind, etag, size, mtime, _) =
            object(change_event(&root(), &entries[0], received()).unwrap());
        assert_eq!(kind, ChangeKind::Modified);
        assert_eq!(etag, None);
        assert_eq!(size, None);
        assert_eq!(mtime, Some(at("2026-11-13T13:18:13.812Z")));
    }

    #[test]
    fn the_recorded_cleared_mtime_entry_decodes_with_its_null_nanos() {
        let frames = recorded(fixtures::CLEARED_MTIME);
        let FeedEvent::Changes {
            cursor,
            changes,
            unknown,
        } = decode(&frames[0]).unwrap()
        else {
            panic!("expected changes");
        };
        assert_eq!(cursor, "6af70e1500000446000000");
        assert!(!unknown, "a null mtimeNanos is not an unknown change");
        assert_eq!(
            changes,
            vec![FeedChange {
                path: "probe-h3-gates/g13/m.txt".into(),
                op: FeedOp::Update,
                size: None,
                xet_hash: None,
                uploaded_at: Some("2026-11-13T13:18:13.812Z".into()),
                mtime: FeedMtime::Cleared,
            }]
        );
    }

    #[test]
    fn an_absent_mtime_on_an_update_stays_absent() {
        let (_, entries, _) = changes(
            "{\"cursor\":\"c1\",\"changes\":[{\"path\":\"a\",\"op\":\"update\",\
             \"xetHash\":\"h\",\"uploadedAt\":\"2026-11-13T12:00:00.000Z\"}]}",
        );
        let (_, kind, etag, _, mtime, event_at) =
            object(change_event(&root(), &entries[0], received()).unwrap());
        assert_eq!(kind, ChangeKind::Modified);
        assert_eq!(etag.as_deref(), Some("h"));
        assert_eq!(mtime, None, "the upload time does not stand in for it");
        assert_eq!(event_at, at("2026-11-13T12:00:00.000Z"));
    }

    #[test]
    fn a_null_size_or_hash_reads_as_absent() {
        let (_, entries, unknown) = changes(
            "{\"cursor\":\"c1\",\"changes\":[{\"path\":\"a\",\"op\":\"update\",\
             \"size\":null,\"xetHash\":null,\"uploadedAt\":null}]}",
        );
        assert!(!unknown);
        assert_eq!(entries[0].size, None);
        assert_eq!(entries[0].xet_hash, None);
        assert_eq!(entries[0].uploaded_at, None);
    }

    #[test]
    fn a_delete_carries_only_its_path() {
        let frames = recorded(fixtures::RENAME);
        let FeedEvent::Changes { changes, .. } = decode(&frames[0]).unwrap() else {
            panic!("expected changes");
        };
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].op, FeedOp::Add);
        assert_eq!(
            changes[1],
            FeedChange {
                path: "probe-h3-gates/g3/b.txt".into(),
                op: FeedOp::Delete,
                size: None,
                xet_hash: None,
                uploaded_at: None,
                mtime: FeedMtime::Absent,
            }
        );
    }

    #[test]
    fn an_unknown_op_marks_the_frame_and_keeps_its_readable_entries() {
        let (cursor, entries, unknown) = changes(
            "{\"cursor\":\"c2\",\"changes\":[{\"path\":\"d/x\",\"op\":\"add\"},\
             {\"path\":\"d/y\",\"op\":\"rename\",\"to\":\"d/z\"},\
             {\"path\":\"d/w\",\"op\":\"delete\"}]}",
        );
        assert_eq!(cursor, "c2");
        assert!(unknown);
        let paths: Vec<_> = entries.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, ["d/x", "d/w"]);
    }

    #[test]
    fn an_entry_without_a_path_marks_the_frame_and_keeps_its_readable_entries() {
        for odd in [
            "{\"op\":\"add\"}",
            "{\"path\":7,\"op\":\"add\"}",
            "{\"path\":\"d/y\"}",
            "{\"path\":\"d/y\",\"op\":\"add\",\"size\":\"big\"}",
            "{\"path\":\"d/y\",\"op\":\"add\",\"mtime\":7}",
            "\"d/y\"",
        ] {
            let (_, entries, unknown) = changes(&format!(
                "{{\"cursor\":\"c2\",\"changes\":[{odd},{{\"path\":\"d/x\",\"op\":\"delete\"}}]}}"
            ));
            assert!(unknown, "entry {odd}");
            assert_eq!(entries.len(), 1, "entry {odd}");
            assert_eq!(entries[0].path, "d/x");
        }
    }

    #[test]
    fn reset_decodes_whatever_its_payload() {
        for payload in ["{\"reason\":\"cursor_too_old\"}", "{}", "nonsense", ""] {
            assert_eq!(decode(&frame("reset", payload)), Ok(FeedEvent::Reset));
        }
    }

    #[test]
    fn reconnect_decodes_whatever_its_payload() {
        for payload in ["{\"cursor\":\"c9\"}", "{}", "nonsense"] {
            assert_eq!(
                decode(&frame("reconnect", payload)),
                Ok(FeedEvent::Reconnect)
            );
        }
    }

    #[test]
    fn an_unknown_event_name_is_ignored() {
        assert_eq!(decode(&frame("heartbeat", "{}")), Ok(FeedEvent::Ignored));
        assert_eq!(decode(&frame("", "x")), Ok(FeedEvent::Ignored));
        assert_eq!(decode(&frame("Ready", "{}")), Ok(FeedEvent::Ignored));
    }

    #[test]
    fn an_add_maps_to_created_with_the_listing_fields() {
        let frames = recorded(fixtures::REPLAY_THEN_READY);
        let FeedEvent::Changes { changes, .. } = decode(&frames[0]).unwrap() else {
            panic!("expected changes");
        };
        let (address, kind, etag, size, mtime, event_at) =
            object(change_event(&root(), &changes[0], received()).unwrap());
        assert_eq!(
            address.as_str(),
            "hf://buckets/acme/demo/probe-h3-gates/g11/seed.txt"
        );
        assert_eq!(kind, ChangeKind::Created);
        assert_eq!(
            etag.as_deref(),
            Some("5823a70f3c477d069042ba02dd7b4f49e0b0d6bda27e4afb30e1843c54abc578")
        );
        assert_eq!(size, Some(9));
        assert_eq!(mtime, Some(at("2026-11-13T12:20:50.779Z")));
        assert_eq!(event_at, at("2026-11-13T12:22:43.209Z"));

        // Without an mtime of its own the object lists with its upload time.
        let mut bare = changes[0].clone();
        bare.mtime = FeedMtime::Absent;
        let (_, _, _, _, mtime, _) = object(change_event(&root(), &bare, received()).unwrap());
        assert_eq!(mtime, Some(at("2026-11-13T12:22:43.209Z")));
    }

    #[test]
    fn an_update_with_only_uploaded_at_maps_to_modified_without_etag_size_or_mtime() {
        let change = FeedChange {
            path: "a.txt".into(),
            op: FeedOp::Update,
            size: None,
            xet_hash: None,
            uploaded_at: Some("2026-11-13T12:00:01.000Z".into()),
            mtime: FeedMtime::Absent,
        };
        let (_, kind, etag, size, mtime, event_at) =
            object(change_event(&root(), &change, received()).unwrap());
        assert_eq!(kind, ChangeKind::Modified);
        assert_eq!((etag, size, mtime), (None, None, None));
        assert_eq!(event_at, at("2026-11-13T12:00:01.000Z"));
        // A timestamp that does not parse is treated as absent.
        let mut odd = change;
        odd.uploaded_at = Some("yesterday".into());
        let (_, _, _, _, _, event_at) = object(change_event(&root(), &odd, received()).unwrap());
        assert_eq!(event_at, received());
    }

    #[test]
    fn a_delete_maps_to_deleted_stamped_at_receipt() {
        let change = FeedChange {
            path: "d/gone.txt".into(),
            op: FeedOp::Delete,
            size: Some(4),
            xet_hash: Some("h".into()),
            uploaded_at: Some("2026-11-13T12:00:01.000Z".into()),
            mtime: FeedMtime::Absent,
        };
        let (address, kind, etag, size, mtime, event_at) =
            object(change_event(&root(), &change, received()).unwrap());
        assert_eq!(address.as_str(), "hf://buckets/acme/demo/d/gone.txt");
        assert_eq!(kind, ChangeKind::Deleted);
        assert_eq!((etag, size, mtime), (None, None, None));
        assert_eq!(event_at, received());
    }

    #[test]
    fn a_recorded_raw_key_maps_to_its_recorded_listed_address() {
        let change = FeedChange {
            path: "probe-events/sp ace/\u{fc}+100%.txt".into(),
            op: FeedOp::Add,
            size: Some(1),
            xet_hash: None,
            uploaded_at: None,
            mtime: FeedMtime::Absent,
        };
        let (address, ..) = object(change_event(&root(), &change, received()).unwrap());
        assert!(
            address
                .as_str()
                .ends_with("probe-events/sp%20ace/%C3%BC+100%25.txt"),
            "got {address}"
        );
        // The address a listing builds for the same raw key.
        assert_eq!(
            address,
            address::join_relative(&root(), &change.path).unwrap()
        );
    }

    #[test]
    fn an_unaddressable_path_is_skipped() {
        for path in ["/leading/slash.txt", "../escape.txt", "d/../../escape.txt"] {
            let change = FeedChange {
                path: path.into(),
                op: FeedOp::Add,
                size: None,
                xet_hash: None,
                uploaded_at: None,
                mtime: FeedMtime::Absent,
            };
            assert_eq!(
                change_event(&root(), &change, received()),
                None,
                "path {path:?}"
            );
        }
    }

    #[test]
    fn decode_failures_report_no_server_text() {
        let Err(Unreadable(text)) = decode(&frame(
            "changes",
            "{\"cursor\":\"secret-cursor\",\"changes\":[{\"path\":\"private/name.txt\"",
        )) else {
            panic!("a truncated frame is unreadable");
        };
        assert!(
            !text.contains("secret-cursor") && !text.contains("private"),
            "{text}"
        );
        assert!(text.contains("frame length"), "{text}");
        let Err(Unreadable(text)) = decode(&frame(
            "changes",
            "{\"cursor\":{\"secret\":\"private/name.txt\"},\"changes\":[]}",
        )) else {
            panic!("a cursor of another type is unreadable");
        };
        assert!(
            !text.contains("secret") && !text.contains("private"),
            "{text}"
        );
    }
}
