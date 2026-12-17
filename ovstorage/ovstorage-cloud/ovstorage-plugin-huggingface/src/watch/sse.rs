// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! An incremental parser for a `text/event-stream` body. Bytes are pushed as
//! the transport yields them; every frame a push completes is returned in
//! order. The Hub's stream ends its lines with a line feed; the parser also
//! accepts the carriage-return forms the format allows.

use std::collections::VecDeque;

/// One dispatched frame: its event name and its `data` lines joined with a
/// line feed. `data` stays bytes; the decoder reads it as JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SseFrame {
    pub(crate) event: String,
    pub(crate) data: Vec<u8>,
}

/// A frame, or one of its lines, grew past the parser's limit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FrameTooLarge;

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

pub(crate) struct SseParser {
    max_frame_bytes: usize,
    /// The bytes of the line being read, without its terminator.
    line: Vec<u8>,
    /// The `event` field of the frame being read; the last value wins.
    event: String,
    /// The `data` lines of the frame being read, joined with a line feed.
    data: Vec<u8>,
    has_data: bool,
    /// The previous byte was a carriage return that ended a line, so a line
    /// feed read next belongs to that line end.
    last_was_cr: bool,
    /// No line has been completed yet, so a byte-order mark may still lead.
    first_line: bool,
    /// The bytes of events read so far: every byte but those of comment
    /// lines and blank lines.
    event_bytes: u64,
}

impl SseParser {
    pub(crate) fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            line: Vec::new(),
            event: String::new(),
            data: Vec::new(),
            has_data: false,
            last_was_cr: false,
            first_line: true,
            event_bytes: 0,
        }
    }

    /// Feed one chunk of the body. Frames may be split at any byte across
    /// chunks and several may share one; each frame the chunk completes is
    /// appended to `out`. After an error the parser is not reusable.
    pub(crate) fn push(
        &mut self,
        chunk: &[u8],
        out: &mut VecDeque<SseFrame>,
    ) -> std::result::Result<(), FrameTooLarge> {
        for &byte in chunk {
            if self.last_was_cr {
                self.last_was_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }
            match byte {
                b'\n' => self.end_line(out),
                b'\r' => {
                    self.last_was_cr = true;
                    self.end_line(out);
                }
                other => {
                    if self.line.len() + self.data.len() >= self.max_frame_bytes {
                        return Err(FrameTooLarge);
                    }
                    self.line.push(other);
                    if self.line[0] != b':' {
                        self.event_bytes += 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// How many bytes of events have been read since the parser was made.
    /// The count grows with every byte of a field line, the line's end
    /// included. The bytes of a comment line and of a blank line are not
    /// counted: a comment belongs to no event.
    pub(crate) fn event_bytes(&self) -> u64 {
        self.event_bytes
    }

    fn end_line(&mut self, out: &mut VecDeque<SseFrame>) {
        let mut line = std::mem::take(&mut self.line);
        if self.first_line {
            self.first_line = false;
            if line.starts_with(BYTE_ORDER_MARK) {
                line.drain(..BYTE_ORDER_MARK.len());
            }
        }
        if line.is_empty() {
            // A blank line dispatches the frame when it carries data and
            // clears the accumulators either way.
            let event = std::mem::take(&mut self.event);
            let data = std::mem::take(&mut self.data);
            if std::mem::take(&mut self.has_data) {
                out.push_back(SseFrame { event, data });
            }
            return;
        }
        if line[0] == b':' {
            // A comment: the Hub's keep-alive ping.
            return;
        }
        self.event_bytes += 1;
        let (field, value) = match line.iter().position(|&byte| byte == b':') {
            Some(colon) => {
                let value = &line[colon + 1..];
                (&line[..colon], value.strip_prefix(b" ").unwrap_or(value))
            }
            None => (&line[..], &b""[..]),
        };
        match field {
            b"event" => self.event = String::from_utf8_lossy(value).into_owned(),
            b"data" => {
                if self.has_data {
                    self.data.push(b'\n');
                }
                self.data.extend_from_slice(value);
                self.has_data = true;
            }
            // `id`, `retry` and unknown fields carry nothing the watch uses.
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! The chunks the Hub's stream was recorded sending, one per constant.

    pub(crate) const READY: &str =
        "event: ready\ndata: {\"cursor\":\"6af70123000000bd000000\"}\n\n";
    pub(crate) const PING: &str = ": ping\n\n";
    pub(crate) const RECONNECT: &str =
        "event: reconnect\ndata: {\"cursor\":\"6af70123000000bd000000\"}\n\n";
    pub(crate) const RESET: &str = "event: reset\ndata: {\"reason\":\"cursor_too_old\"}\n\n";
    /// A replayed change and the `ready` that follows it, in one chunk.
    pub(crate) const REPLAY_THEN_READY: &str = concat!(
        "event: changes\ndata: {\"cursor\":\"6af7011300000171000000\",\"changes\":[",
        "{\"path\":\"probe-h3-gates/g11/seed.txt\",\"op\":\"add\",\"size\":9,",
        "\"xetHash\":\"5823a70f3c477d069042ba02dd7b4f49e0b0d6bda27e4afb30e1843c54abc578\",",
        "\"uploadedAt\":\"2026-11-13T12:22:43.209Z\",\"mtime\":\"2026-11-13T12:20:50.779Z\",",
        "\"mtimeNanos\":0}]}\n\n",
        "event: ready\ndata: {\"cursor\":\"6af7011300000171000000\"}\n\n",
    );
    /// One rename as one frame: the destination added, the source deleted.
    pub(crate) const RENAME: &str = concat!(
        "event: changes\ndata: {\"cursor\":\"6af70da6000013e5000000\",\"changes\":[",
        "{\"path\":\"probe-h3-gates/g3/c.txt\",\"op\":\"add\",\"size\":10,",
        "\"xetHash\":\"21f71d44208f055cba3b9d07c48ea04ae447519461008d9692a18e2bb06f907e\",",
        "\"uploadedAt\":\"2026-11-13T13:16:22.051Z\",\"mtime\":\"2026-11-13T13:16:21.977Z\",",
        "\"mtimeNanos\":0},{\"path\":\"probe-h3-gates/g3/b.txt\",\"op\":\"delete\"}]}\n\n",
    );
    /// An update whose mtime was cleared.
    pub(crate) const CLEARED_MTIME: &str = concat!(
        "event: changes\ndata: {\"cursor\":\"6af70e1500000446000000\",\"changes\":[",
        "{\"path\":\"probe-h3-gates/g13/m.txt\",\"op\":\"update\",",
        "\"uploadedAt\":\"2026-11-13T13:18:13.812Z\",\"mtime\":null,\"mtimeNanos\":null}]}\n\n",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(chunks: &[&[u8]]) -> Vec<SseFrame> {
        let mut parser = SseParser::new(1 << 20);
        let mut out = VecDeque::new();
        for chunk in chunks {
            parser.push(chunk, &mut out).expect("within the limit");
        }
        out.into()
    }

    fn frame(event: &str, data: &str) -> SseFrame {
        SseFrame {
            event: event.into(),
            data: data.as_bytes().to_vec(),
        }
    }

    #[test]
    fn a_frame_is_its_event_and_data_lines_up_to_the_blank_line() {
        let frames = parse(&[b"event: ready\ndata: {\"cursor\":\"c0\"}\n"]);
        assert!(frames.is_empty(), "no blank line yet");
        let frames = parse(&[b"event: ready\ndata: {\"cursor\":\"c0\"}\n\n"]);
        assert_eq!(frames, vec![frame("ready", "{\"cursor\":\"c0\"}")]);
    }

    #[test]
    fn frames_split_at_every_byte_offset_parse_the_same() {
        let whole = format!("{}{}", fixtures::REPLAY_THEN_READY, fixtures::RENAME);
        let expected = parse(&[whole.as_bytes()]);
        assert_eq!(expected.len(), 3);
        for split in 0..=whole.len() {
            let (head, tail) = whole.as_bytes().split_at(split);
            assert_eq!(parse(&[head, tail]), expected, "split at byte {split}");
        }
    }

    #[test]
    fn several_frames_in_one_chunk_are_all_dispatched() {
        let chunk =
            "event: changes\ndata: 1\n\nevent: ready\ndata: 2\n\nevent: changes\ndata: 3\n\n";
        assert_eq!(
            parse(&[chunk.as_bytes()]),
            vec![
                frame("changes", "1"),
                frame("ready", "2"),
                frame("changes", "3")
            ]
        );
    }

    #[test]
    fn a_ping_comment_dispatches_nothing() {
        assert!(parse(&[fixtures::PING.as_bytes()]).is_empty());
        // A comment inside a frame does not disturb it.
        assert_eq!(
            parse(&[b"event: ready\n: ping\ndata: x\n\n"]),
            vec![frame("ready", "x")]
        );
    }

    #[test]
    fn crlf_line_ends_are_accepted() {
        assert_eq!(
            parse(&[b"event: ready\r\ndata: x\r\n\r\n"]),
            vec![frame("ready", "x")]
        );
    }

    #[test]
    fn cr_only_line_ends_are_accepted() {
        assert_eq!(
            parse(&[b"event: ready\rdata: x\r\r"]),
            vec![frame("ready", "x")]
        );
    }

    #[test]
    fn a_crlf_split_across_two_chunks_is_one_line_end() {
        // The frame is dispatched on the carriage return of its blank line;
        // the line feed that opens the next chunk is not a second blank line.
        let mut parser = SseParser::new(1 << 20);
        let mut out = VecDeque::new();
        parser
            .push(b"event: ready\r\ndata: x\r\n\r", &mut out)
            .unwrap();
        assert_eq!(out.len(), 1, "dispatched without waiting for the line feed");
        parser.push(b"\nevent: changes\r", &mut out).unwrap();
        parser.push(b"\ndata: y\r\n\r\n", &mut out).unwrap();
        assert_eq!(
            Vec::from(out),
            vec![frame("ready", "x"), frame("changes", "y")]
        );
    }

    #[test]
    fn mixed_line_ends_in_one_stream_parse() {
        assert_eq!(
            parse(&[b"event: ready\r\ndata: x\n\revent: changes\rdata: y\n\n"]),
            vec![frame("ready", "x"), frame("changes", "y")]
        );
    }

    #[test]
    fn a_field_without_a_space_after_the_colon_is_read() {
        assert_eq!(
            parse(&[b"event:ready\ndata:x\n\n"]),
            vec![frame("ready", "x")]
        );
        // Only one leading space is removed.
        assert_eq!(parse(&[b"data:  x\n\n"]), vec![frame("", " x")]);
        // A line without a colon is a field with an empty value.
        assert_eq!(parse(&[b"data\n\n"]), vec![frame("", "")]);
    }

    #[test]
    fn id_and_retry_fields_are_ignored() {
        assert_eq!(
            parse(&[b"id: 7\nretry: 1000\nevent: ready\nunknown: z\ndata: x\n\n"]),
            vec![frame("ready", "x")]
        );
    }

    #[test]
    fn a_frame_without_data_is_not_dispatched() {
        // The event name of a frame without data does not leak into the next.
        assert_eq!(
            parse(&[b"event: ready\n\ndata: x\n\n"]),
            vec![frame("", "x")]
        );
    }

    #[test]
    fn data_lines_are_joined_with_a_newline() {
        assert_eq!(
            parse(&[b"event: changes\ndata: {\ndata: }\n\n"]),
            vec![frame("changes", "{\n}")]
        );
    }

    #[test]
    fn a_leading_byte_order_mark_is_dropped() {
        assert_eq!(
            parse(&[b"\xEF\xBB\xBFevent: ready\ndata: x\n\n"]),
            vec![frame("ready", "x")]
        );
        // Split inside the mark.
        assert_eq!(
            parse(&[b"\xEF", b"\xBB\xBFevent: ready\ndata: x\n\n"]),
            vec![frame("ready", "x")]
        );
    }

    #[test]
    fn raw_utf8_in_data_is_preserved() {
        let chunk = "event: changes\ndata: {\"path\":\"sp ace/\u{fc}+100%.txt\"}\n\n";
        assert_eq!(
            parse(&[chunk.as_bytes()]),
            vec![frame("changes", "{\"path\":\"sp ace/\u{fc}+100%.txt\"}")]
        );
    }

    #[test]
    fn a_frame_past_the_limit_is_refused() {
        let mut parser = SseParser::new(16);
        let mut out = VecDeque::new();
        assert_eq!(parser.push(b"data: 0123456789\n", &mut out), Ok(()));
        // The second data line takes the frame past sixteen bytes.
        assert_eq!(
            parser.push(b"data: 0123456789\n\n", &mut out),
            Err(FrameTooLarge)
        );
        assert!(out.is_empty());
        // One line alone past the limit is refused too, a comment included.
        let mut parser = SseParser::new(16);
        assert_eq!(
            parser.push(b": 0123456789012345678\n", &mut out),
            Err(FrameTooLarge)
        );
    }

    #[test]
    fn the_recorded_chunks_parse_to_the_recorded_frames() {
        assert_eq!(
            parse(&[fixtures::READY.as_bytes()]),
            vec![frame("ready", "{\"cursor\":\"6af70123000000bd000000\"}")]
        );
        assert!(parse(&[fixtures::PING.as_bytes()]).is_empty());
        assert_eq!(
            parse(&[fixtures::RECONNECT.as_bytes()]),
            vec![frame(
                "reconnect",
                "{\"cursor\":\"6af70123000000bd000000\"}"
            )]
        );
        assert_eq!(
            parse(&[fixtures::RESET.as_bytes()]),
            vec![frame("reset", "{\"reason\":\"cursor_too_old\"}")]
        );
        let replay = parse(&[fixtures::REPLAY_THEN_READY.as_bytes()]);
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[0].event, "changes");
        assert!(
            replay[0]
                .data
                .starts_with(b"{\"cursor\":\"6af7011300000171000000\"")
        );
        assert_eq!(
            replay[1],
            frame("ready", "{\"cursor\":\"6af7011300000171000000\"}")
        );
        let rename = parse(&[fixtures::RENAME.as_bytes()]);
        assert_eq!(rename.len(), 1);
        assert!(
            rename[0]
                .data
                .ends_with(b"{\"path\":\"probe-h3-gates/g3/b.txt\",\"op\":\"delete\"}]}")
        );
        let cleared = parse(&[fixtures::CLEARED_MTIME.as_bytes()]);
        assert_eq!(cleared.len(), 1);
        assert!(
            cleared[0]
                .data
                .ends_with(b"\"mtime\":null,\"mtimeNanos\":null}]}")
        );
    }

    #[test]
    fn the_count_of_event_bytes_grows_with_every_piece_of_an_event_and_with_no_comment() {
        let mut parser = SseParser::new(1 << 20);
        let mut out = VecDeque::new();
        let mut counted = 0;
        let frame = fixtures::RENAME.as_bytes();
        // Every piece of a frame but the blank line that ends it adds to
        // the count, wherever the frame is cut.
        for piece in frame[..frame.len() - 1].chunks(3) {
            parser.push(piece, &mut out).unwrap();
            assert!(parser.event_bytes() > counted, "{counted}");
            counted = parser.event_bytes();
        }
        assert_eq!(counted, frame.len() as u64 - 1);
        assert!(out.is_empty());
        parser.push(&frame[frame.len() - 1..], &mut out).unwrap();
        assert_eq!(out.len(), 1);
        // A keep-alive comment is no part of an event, whole or in pieces.
        for piece in [": pi", "ng\n", "\n", fixtures::PING] {
            parser.push(piece.as_bytes(), &mut out).unwrap();
            assert_eq!(parser.event_bytes(), counted, "{piece:?}");
        }
        // The count is not started over by a completed frame.
        parser.push(b"retry: 5\n", &mut out).unwrap();
        assert_eq!(parser.event_bytes(), counted + 9);
    }
}
