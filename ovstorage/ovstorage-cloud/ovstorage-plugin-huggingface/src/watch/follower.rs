// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The protocol state of one connection's change-feed stream: the cursor it
//! may resume from, how the next stream is opened after one ends, and when
//! the watches are told `Lapsed`. The follower performs no I/O and reads no
//! clock; the producer passes every instant in.
//!
//! After a stream ends the next one is opened by cursor while the Hub can
//! still honour it, and the Hub then replays exactly what was missed. When
//! the cursor is past its window, was refused, or was not confirmed, the
//! next stream is opened without a resume point and one `Lapsed` follows its
//! `ready`, so a consumer that relists on it is already covered by a live
//! stream.

use std::time::SystemTime;

use ovstorage_plugin::*;
use tokio::time::Instant;

use super::feed::{FeedEvent, change_event};
use super::{CURSOR_GIVE_UP, DOWN_LAPSE_AFTER, UNKNOWN_LAPSE_HOLD, WATCH_LOG_TARGET};

/// How one events request names its starting point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Resume {
    /// No resume point: the stream starts from the moment it is opened.
    Live,
    /// The cursor of the last frame received, sent back byte for byte.
    Cursor(String),
}

/// Why a `Lapsed` was reported; the value of the `lapse_reason` log field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LapseClass {
    /// The Hub answered the cursor with `reset` or `400`.
    CursorRefused,
    /// The Hub's `ready` to a cursor request did not confirm the cursor.
    CursorUnconfirmed,
    /// The cursor was past its window and was not sent.
    CursorAged,
    /// The last `ready` carried no cursor.
    NoCursor,
    /// The last session ended on a frame the plugin cannot read.
    UnreadableFrame,
    /// A frame held a change of a kind the plugin does not know.
    UnknownChange,
    /// No stream could be opened for a minute.
    Outage,
    /// The connection's token was replaced, and an event read under the
    /// previous one was dropped after the cursor had moved past it.
    TokenReplaced,
}

impl LapseClass {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::CursorRefused => "cursor_refused",
            Self::CursorUnconfirmed => "cursor_unconfirmed",
            Self::CursorAged => "cursor_aged",
            Self::NoCursor => "no_cursor",
            Self::UnreadableFrame => "unreadable_frame",
            Self::UnknownChange => "unknown_change",
            Self::Outage => "outage",
            Self::TokenReplaced => "token_replaced",
        }
    }
}

/// How the next stream is opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    Cursor(String),
    /// Without a resume point. `lapse` is the class of the `Lapsed` that
    /// follows the stream's `ready`; `None` on the first open, which owes
    /// none because the watch starts there.
    Live {
        lapse: Option<LapseClass>,
    },
}

/// How a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The Hub announced the end of the stream.
    Reconnect,
    /// The Hub sent `reset`.
    Reset,
    /// The Hub answered a cursor request with `400`.
    ResumeRefused,
    /// A cursor session's `ready` did not confirm the cursor.
    Unconfirmed,
    /// The body ended, or a read failed.
    Closed,
    /// Nothing was read for the idle timeout.
    Idle,
    /// A frame could not be read.
    Unreadable,
    /// The connection's token changed under the stream.
    Rotated,
}

/// What the producer does after handing the follower one event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    Continue,
    /// The session is established: this event was its accepted `ready`.
    Ready,
    Ended(End),
}

/// The session in progress, between `opened` and `on_end`.
#[derive(Debug)]
struct Session {
    resume: Resume,
    ready: bool,
    /// The cursor of the last frame delivered before `ready`: what a
    /// resume's `ready` echoes when the Hub replayed something.
    replayed_cursor: Option<String>,
    replayed_entries: usize,
}

#[derive(Debug, Default)]
pub(crate) struct Follower {
    /// The newest cursor received in a `ready` or `changes` frame. Never
    /// parsed, compared for order, derived or logged.
    resume: Option<String>,
    /// The latest instant at which `resume` is still sent. An upper bound on
    /// the cursor's usable life: a cursor adopted from a replay is as old as
    /// the change it names, and the Hub's own refusal decides.
    give_up_at: Option<Instant>,
    /// A session has reached `ready` at least once.
    established: bool,
    /// The last accepted `ready` carried no cursor.
    ready_cursorless: bool,
    /// The last session ended on a frame the plugin could not read.
    broken: bool,
    /// The Hub refused, or did not confirm, the cursor now held. It belongs
    /// to that cursor string and is cleared when `resume` changes.
    cursor_refused: Option<LapseClass>,
    /// The `Lapsed` owed after the next `ready`.
    pending_lapse: Option<LapseClass>,
    /// When the stream was last lost, while none is established.
    down_since: Option<Instant>,
    /// The outage `Lapsed` was sent for the current outage.
    outage_lapsed: bool,
    /// While set and in the future, an unknown change sends no `Lapsed` of
    /// its own.
    unknown_hold_until: Option<Instant>,
    /// An unknown change arrived inside the hold.
    unknown_pending: bool,
    session: Option<Session>,
}

impl Follower {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// How the next stream is opened at `now`: by cursor when one is held,
    /// is inside its window, was not refused and the last session was
    /// readable; otherwise without a resume point.
    pub(crate) fn plan(&self, now: Instant) -> Plan {
        if !self.established {
            return Plan::Live { lapse: None };
        }
        match self.cursor_obstacle(now) {
            None => Plan::Cursor(self.resume.clone().unwrap_or_default()),
            Some(class) => Plan::Live { lapse: Some(class) },
        }
    }

    /// The first reason the held cursor cannot be sent, if any.
    fn cursor_obstacle(&self, now: Instant) -> Option<LapseClass> {
        if self.broken {
            return Some(LapseClass::UnreadableFrame);
        }
        if self.resume.is_none() {
            return Some(LapseClass::NoCursor);
        }
        if let Some(class) = self.cursor_refused {
            return Some(class);
        }
        match self.give_up_at {
            Some(give_up_at) if now < give_up_at => None,
            _ => Some(LapseClass::CursorAged),
        }
    }

    /// A response head arrived for a request made as `resume`. A stream
    /// opened without a resume point after the first owes one `Lapsed`,
    /// kept until a `ready` is accepted.
    pub(crate) fn opened(&mut self, resume: &Resume, now: Instant) {
        if self.established && *resume == Resume::Live && self.pending_lapse.is_none() {
            self.pending_lapse = Some(
                self.cursor_obstacle(now)
                    .unwrap_or(LapseClass::CursorRefused),
            );
        }
        self.session = Some(Session {
            resume: resume.clone(),
            ready: false,
            replayed_cursor: None,
            replayed_entries: 0,
        });
    }

    /// Hand one decoded event to the follower. The events to deliver are
    /// appended to `out` in order.
    pub(crate) fn on_event(
        &mut self,
        event: FeedEvent,
        address_root: &Url,
        now: Instant,
        received_at: SystemTime,
        out: &mut Vec<BackendChangeEvent>,
    ) -> Flow {
        let Some(session) = self.session.as_mut() else {
            return Flow::Continue;
        };
        match event {
            FeedEvent::Ready { cursor } => {
                if session.ready {
                    // A second `ready` in one session changes nothing but
                    // the position.
                    if let Some(cursor) = cursor {
                        self.adopt(cursor, now);
                    }
                    return Flow::Continue;
                }
                if let Resume::Cursor(sent) = &session.resume {
                    // The resume is exact only when `ready` names the cursor
                    // that was sent or the last change that was replayed.
                    let expected = session.replayed_cursor.as_deref().unwrap_or(sent);
                    if cursor.as_deref() != Some(expected) {
                        return Flow::Ended(End::Unconfirmed);
                    }
                    if session.replayed_entries > 0 {
                        tracing::debug!(
                            target: WATCH_LOG_TARGET,
                            plugin = "huggingface",
                            replayed_entries = session.replayed_entries,
                            "huggingface: cursor_resumed",
                        );
                    }
                }
                session.ready = true;
                match cursor {
                    Some(cursor) => {
                        self.ready_cursorless = false;
                        self.adopt(cursor, now);
                    }
                    None => {
                        self.ready_cursorless = true;
                        self.resume = None;
                        self.give_up_at = None;
                    }
                }
                self.established = true;
                self.cursor_refused = None;
                self.broken = false;
                self.down_since = None;
                self.outage_lapsed = false;
                if let Some(class) = self.pending_lapse.take() {
                    self.lapse(class, out);
                }
                Flow::Ready
            }
            FeedEvent::Changes {
                cursor,
                changes,
                unknown,
            } => {
                if !session.ready && session.resume == Resume::Live {
                    tracing::debug!(
                        target: WATCH_LOG_TARGET,
                        plugin = "huggingface",
                        entries = changes.len(),
                        "huggingface: a changes frame arrived before ready on a stream \
                         opened without a resume point; it predates the watch and is dropped",
                    );
                    return Flow::Continue;
                }
                if !session.ready {
                    session.replayed_cursor = Some(cursor.clone());
                    session.replayed_entries += changes.len();
                }
                out.extend(
                    changes
                        .iter()
                        .filter_map(|change| change_event(address_root, change, received_at)),
                );
                self.adopt(cursor, now);
                if unknown {
                    self.unknown_change(now, out);
                }
                Flow::Continue
            }
            FeedEvent::Reset => Flow::Ended(End::Reset),
            FeedEvent::Reconnect => Flow::Ended(End::Reconnect),
            FeedEvent::Ignored => Flow::Continue,
        }
    }

    /// Take `cursor` as the resume point. A different string starts a new
    /// window and forgets a refusal, which belonged to the string it
    /// replaces; the string already held keeps its window.
    fn adopt(&mut self, cursor: String, now: Instant) {
        if self.resume.as_deref() == Some(cursor.as_str()) {
            return;
        }
        self.resume = Some(cursor);
        self.give_up_at = Some(now + CURSOR_GIVE_UP);
        self.cursor_refused = None;
    }

    /// A frame held a change the plugin cannot classify. The first sends
    /// `Lapsed` at once and starts a hold; inside the hold further ones are
    /// remembered and reported together when it ends.
    fn unknown_change(&mut self, now: Instant, out: &mut Vec<BackendChangeEvent>) {
        match self.unknown_hold_until {
            Some(until) if now < until => self.unknown_pending = true,
            _ => {
                self.lapse(LapseClass::UnknownChange, out);
                self.unknown_hold_until = Some(now + UNKNOWN_LAPSE_HOLD);
            }
        }
    }

    fn lapse(&mut self, class: LapseClass, out: &mut Vec<BackendChangeEvent>) {
        tracing::info!(
            target: WATCH_LOG_TARGET,
            plugin = "huggingface",
            lapse_reason = class.as_str(),
            "huggingface: the bucket watch reports Lapsed",
        );
        // Every consumer relists on any `Lapsed`, which covers an unknown
        // change still waiting for its hold to end.
        self.unknown_pending = false;
        out.push(BackendChangeEvent::Lapsed { since: None });
    }

    /// One `Lapsed` is owed after the next accepted `ready`, whichever way
    /// that stream is opened. The producer asks for it when it drops an
    /// event the cursor has already moved past, so a resume by cursor would
    /// not bring the event back.
    pub(crate) fn owe_lapse(&mut self, class: LapseClass) {
        self.pending_lapse.get_or_insert(class);
    }

    /// Report one `Lapsed` now when a session is past `ready`, and after the
    /// next accepted `ready` otherwise, so that the consumer's relist is
    /// always covered by a live stream.
    pub(crate) fn lapse_when_live(&mut self, class: LapseClass, out: &mut Vec<BackendChangeEvent>) {
        if self.session.as_ref().is_some_and(|session| session.ready) {
            self.lapse(class, out);
        } else {
            self.owe_lapse(class);
        }
    }

    /// The session ended as `end`, or a cursor request was refused before a
    /// stream opened. Returns whether the next attempt is taken at once: a
    /// step down from a cursor the Hub answered, or a reopen under a new
    /// token. Every other end waits the reconnect delay unless the session
    /// had been healthy.
    pub(crate) fn on_end(&mut self, end: End, now: Instant) -> bool {
        let session = self.session.take();
        if self.established && self.down_since.is_none() {
            self.down_since = Some(now);
        }
        let on_cursor = session
            .as_ref()
            .is_some_and(|session| matches!(session.resume, Resume::Cursor(_)));
        match end {
            End::ResumeRefused => {
                self.cursor_refused = Some(LapseClass::CursorRefused);
                true
            }
            End::Reset if on_cursor => {
                self.cursor_refused = Some(LapseClass::CursorRefused);
                true
            }
            End::Unconfirmed => {
                self.cursor_refused = Some(LapseClass::CursorUnconfirmed);
                true
            }
            End::Unreadable => {
                self.broken = true;
                false
            }
            End::Rotated => true,
            End::Reset | End::Reconnect | End::Closed | End::Idle => false,
        }
    }

    /// The next instant at which [`Self::on_deadline`] has something to do:
    /// the outage notice, or the end of an unknown-change hold that has a
    /// change pending.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        let outage = match self.down_since {
            Some(down_since) if !self.outage_lapsed => Some(down_since + DOWN_LAPSE_AFTER),
            _ => None,
        };
        let hold = self.unknown_hold_until.filter(|_| self.unknown_pending);
        match (outage, hold) {
            (Some(outage), Some(hold)) => Some(outage.min(hold)),
            (outage, hold) => outage.or(hold),
        }
    }

    pub(crate) fn on_deadline(&mut self, now: Instant, out: &mut Vec<BackendChangeEvent>) {
        if let Some(down_since) = self.down_since
            && !self.outage_lapsed
            && now >= down_since + DOWN_LAPSE_AFTER
        {
            self.outage_lapsed = true;
            self.lapse(LapseClass::Outage, out);
        }
        if let Some(until) = self.unknown_hold_until
            && now >= until
        {
            self.unknown_hold_until = None;
            if self.unknown_pending {
                self.lapse(LapseClass::UnknownChange, out);
                self.unknown_hold_until = Some(now + UNKNOWN_LAPSE_HOLD);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watch::feed::{FeedChange, FeedMtime, FeedOp};
    use std::time::Duration;

    const MINUTE: Duration = Duration::from_secs(60);
    const SECOND: Duration = Duration::from_secs(1);

    fn root() -> Url {
        address::parse("hf://buckets/acme/demo/").unwrap()
    }

    fn wall() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn add(path: &str) -> FeedChange {
        FeedChange {
            path: path.into(),
            op: FeedOp::Add,
            size: Some(1),
            xet_hash: Some("h".into()),
            uploaded_at: None,
            mtime: FeedMtime::Absent,
        }
    }

    fn ready(cursor: &str) -> FeedEvent {
        FeedEvent::Ready {
            cursor: Some(cursor.into()),
        }
    }

    fn frame(cursor: &str, paths: &[&str]) -> FeedEvent {
        FeedEvent::Changes {
            cursor: cursor.into(),
            changes: paths.iter().map(|path| add(path)).collect(),
            unknown: false,
        }
    }

    fn unknown_frame(cursor: &str, paths: &[&str]) -> FeedEvent {
        FeedEvent::Changes {
            cursor: cursor.into(),
            changes: paths.iter().map(|path| add(path)).collect(),
            unknown: true,
        }
    }

    /// What one event produced: the flow and the delivered items, each as
    /// its key under the root or `"Lapsed"`.
    fn feed(follower: &mut Follower, event: FeedEvent, now: Instant) -> (Flow, Vec<String>) {
        let mut out = Vec::new();
        let flow = follower.on_event(event, &root(), now, wall(), &mut out);
        (flow, names(out))
    }

    fn names(out: Vec<BackendChangeEvent>) -> Vec<String> {
        out.into_iter()
            .map(|event| match event {
                BackendChangeEvent::Object { address, .. } => address
                    .as_str()
                    .strip_prefix("hf://buckets/acme/demo/")
                    .unwrap()
                    .to_string(),
                BackendChangeEvent::Lapsed { since } => {
                    assert_eq!(since, None);
                    "Lapsed".to_string()
                }
            })
            .collect()
    }

    /// A follower whose first stream reached `ready(c0)` at `start`.
    fn established(start: Instant) -> Follower {
        let mut follower = Follower::new();
        assert_eq!(follower.plan(start), Plan::Live { lapse: None });
        follower.opened(&Resume::Live, start);
        assert_eq!(
            feed(&mut follower, ready("c0"), start),
            (Flow::Ready, vec![])
        );
        follower
    }

    /// Open the stream `plan` names and return the resume it was opened as.
    fn open_planned(follower: &mut Follower, now: Instant) -> Resume {
        let resume = match follower.plan(now) {
            Plan::Cursor(cursor) => Resume::Cursor(cursor),
            Plan::Live { .. } => Resume::Live,
        };
        follower.opened(&resume, now);
        resume
    }

    #[test]
    fn the_first_open_is_parameterless_and_takes_the_ready_cursor() {
        let start = Instant::now();
        let mut follower = established(start);
        assert!(!follower.on_end(End::Closed, start + SECOND));
        assert_eq!(follower.plan(start + SECOND), Plan::Cursor("c0".into()));
    }

    #[test]
    fn a_frame_before_ready_on_a_parameterless_open_is_dropped() {
        let start = Instant::now();
        let mut follower = Follower::new();
        follower.opened(&Resume::Live, start);
        assert_eq!(
            feed(&mut follower, frame("c9", &["old.txt"]), start),
            (Flow::Continue, vec![])
        );
        assert_eq!(
            feed(&mut follower, ready("c0"), start),
            (Flow::Ready, vec![])
        );
        // The dropped frame's cursor was not adopted.
        follower.on_end(End::Closed, start);
        assert_eq!(follower.plan(start), Plan::Cursor("c0".into()));
    }

    #[test]
    fn a_live_frame_advances_the_cursor_and_its_deadline() {
        let start = Instant::now();
        let mut follower = established(start);
        let later = start + MINUTE * 10;
        assert_eq!(
            feed(&mut follower, frame("c1", &["a.txt"]), later),
            (Flow::Continue, vec!["a.txt".to_string()])
        );
        follower.on_end(End::Closed, later);
        // Twenty minutes after `ready`, ten after the frame: `c0` would be
        // past its window, `c1` is inside its own.
        assert_eq!(
            follower.plan(start + MINUTE * 20),
            Plan::Cursor("c1".into())
        );
        assert_eq!(
            follower.plan(later + CURSOR_GIVE_UP),
            Plan::Live {
                lapse: Some(LapseClass::CursorAged)
            }
        );
    }

    #[test]
    fn entries_of_one_frame_are_delivered_in_order_and_never_merged() {
        let start = Instant::now();
        let mut follower = established(start);
        let (_, delivered) = feed(
            &mut follower,
            frame("c1", &["a.txt", "b.txt", "a.txt", "a.txt"]),
            start,
        );
        assert_eq!(delivered, ["a.txt", "b.txt", "a.txt", "a.txt"]);
    }

    #[test]
    fn a_cursor_inside_the_window_is_resumed_and_its_replay_delivered_once() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + MINUTE);
        assert_eq!(
            open_planned(&mut follower, start + MINUTE),
            Resume::Cursor("c0".into())
        );
        assert_eq!(
            feed(
                &mut follower,
                frame("c2", &["x.txt", "y.txt"]),
                start + MINUTE
            ),
            (
                Flow::Continue,
                vec!["x.txt".to_string(), "y.txt".to_string()]
            )
        );
        assert_eq!(
            feed(&mut follower, ready("c2"), start + MINUTE),
            (Flow::Ready, vec![]),
            "an exact resume reports nothing more"
        );
    }

    #[test]
    fn a_resume_that_missed_nothing_keeps_the_cursor_and_its_deadline() {
        let start = Instant::now();
        let mut follower = established(start);
        let cut = start + MINUTE * 10;
        follower.on_end(End::Closed, cut);
        open_planned(&mut follower, cut);
        assert_eq!(feed(&mut follower, ready("c0"), cut), (Flow::Ready, vec![]));
        follower.on_end(End::Closed, cut);
        // The echoed cursor is the string already held: its window still
        // counts from when it was first received.
        assert_eq!(
            follower.plan(start + CURSOR_GIVE_UP - SECOND),
            Plan::Cursor("c0".into())
        );
        assert_eq!(
            follower.plan(start + CURSOR_GIVE_UP),
            Plan::Live {
                lapse: Some(LapseClass::CursorAged)
            }
        );
    }

    #[test]
    fn a_resume_that_replayed_takes_the_replayed_cursor_with_a_new_deadline() {
        let start = Instant::now();
        let mut follower = established(start);
        let cut = start + MINUTE * 10;
        follower.on_end(End::Closed, cut);
        open_planned(&mut follower, cut);
        feed(&mut follower, frame("c2", &["x.txt"]), cut);
        assert_eq!(feed(&mut follower, ready("c2"), cut), (Flow::Ready, vec![]));
        follower.on_end(End::Closed, cut);
        assert_eq!(
            follower.plan(cut + CURSOR_GIVE_UP - SECOND),
            Plan::Cursor("c2".into())
        );
    }

    #[test]
    fn a_cursor_between_thirteen_and_fifteen_minutes_is_still_tried() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + MINUTE * 13);
        for minutes in [13, 14, 15] {
            assert_eq!(
                follower.plan(start + MINUTE * minutes),
                Plan::Cursor("c0".into()),
                "at {minutes} minutes"
            );
        }
        // Between fifteen and sixteen minutes the Hub's own answer decides.
        assert_eq!(
            follower.plan(start + MINUTE * 16 - SECOND),
            Plan::Cursor("c0".into())
        );
    }

    #[test]
    fn a_cursor_past_sixteen_minutes_is_not_tried_and_the_reopen_lapses() {
        let start = Instant::now();
        let mut follower = established(start);
        let end = start + MINUTE * 20;
        assert!(!follower.on_end(End::Reconnect, end));
        assert_eq!(
            follower.plan(end),
            Plan::Live {
                lapse: Some(LapseClass::CursorAged)
            }
        );
        assert_eq!(open_planned(&mut follower, end), Resume::Live);
        assert_eq!(
            feed(&mut follower, ready("c1"), end),
            (Flow::Ready, vec!["Lapsed".to_string()])
        );
        // The new stream's cursor is young.
        follower.on_end(End::Closed, end + SECOND);
        assert_eq!(follower.plan(end + SECOND), Plan::Cursor("c1".into()));
    }

    #[test]
    fn a_reset_to_a_cursor_opens_parameterless_and_lapses_once() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + SECOND);
        open_planned(&mut follower, start + SECOND);
        assert_eq!(
            feed(&mut follower, FeedEvent::Reset, start + SECOND),
            (Flow::Ended(End::Reset), vec![])
        );
        assert!(
            follower.on_end(End::Reset, start + SECOND),
            "the Hub answered: the step down is taken at once"
        );
        assert_eq!(
            follower.plan(start + SECOND),
            Plan::Live {
                lapse: Some(LapseClass::CursorRefused)
            }
        );
        assert_eq!(open_planned(&mut follower, start + SECOND), Resume::Live);
        assert_eq!(
            feed(&mut follower, ready("c1"), start + SECOND),
            (Flow::Ready, vec!["Lapsed".to_string()])
        );
        // Once, and the stream continues.
        assert_eq!(
            feed(&mut follower, frame("c2", &["a.txt"]), start + SECOND * 2),
            (Flow::Continue, vec!["a.txt".to_string()])
        );
        // A `400` to a cursor request is the same refusal.
        let mut follower = established(start);
        follower.on_end(End::Closed, start + SECOND);
        assert!(follower.on_end(End::ResumeRefused, start + SECOND));
        assert_eq!(
            follower.plan(start + SECOND),
            Plan::Live {
                lapse: Some(LapseClass::CursorRefused)
            }
        );
    }

    #[test]
    fn a_cursor_ready_that_echoes_the_cursor_sent_is_exact() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Reconnect, start + SECOND);
        open_planned(&mut follower, start + SECOND);
        assert_eq!(
            feed(&mut follower, ready("c0"), start + SECOND),
            (Flow::Ready, vec![])
        );
    }

    #[test]
    fn a_cursor_ready_that_echoes_the_last_replayed_cursor_is_exact() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Reconnect, start + SECOND);
        open_planned(&mut follower, start + SECOND);
        feed(&mut follower, frame("c1", &["a.txt"]), start + SECOND);
        feed(&mut follower, frame("c2", &["b.txt"]), start + SECOND);
        assert_eq!(
            feed(&mut follower, ready("c2"), start + SECOND),
            (Flow::Ready, vec![])
        );
        // After a replay the cursor that was sent no longer confirms.
        let mut follower = established(start);
        follower.on_end(End::Reconnect, start + SECOND);
        open_planned(&mut follower, start + SECOND);
        feed(&mut follower, frame("c1", &["a.txt"]), start + SECOND);
        assert_eq!(
            feed(&mut follower, ready("c0"), start + SECOND).0,
            Flow::Ended(End::Unconfirmed)
        );
    }

    #[test]
    fn a_cursor_ready_with_another_cursor_is_unconfirmed_and_steps_down() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + SECOND);
        open_planned(&mut follower, start + SECOND);
        assert_eq!(
            feed(&mut follower, ready("c9"), start + SECOND),
            (Flow::Ended(End::Unconfirmed), vec![]),
            "the session is not treated as ready"
        );
        assert!(follower.on_end(End::Unconfirmed, start + SECOND));
        // The unrelated cursor was not adopted, and the one held is not
        // sent again.
        assert_eq!(
            follower.plan(start + SECOND),
            Plan::Live {
                lapse: Some(LapseClass::CursorUnconfirmed)
            }
        );
        open_planned(&mut follower, start + SECOND);
        assert_eq!(
            feed(&mut follower, ready("c3"), start + SECOND),
            (Flow::Ready, vec!["Lapsed".to_string()])
        );
    }

    #[test]
    fn a_cursor_ready_without_a_cursor_is_unconfirmed_and_steps_down() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + SECOND);
        open_planned(&mut follower, start + SECOND);
        assert_eq!(
            feed(
                &mut follower,
                FeedEvent::Ready { cursor: None },
                start + SECOND
            )
            .0,
            Flow::Ended(End::Unconfirmed)
        );
        assert!(follower.on_end(End::Unconfirmed, start + SECOND));
        assert_eq!(
            follower.plan(start + SECOND),
            Plan::Live {
                lapse: Some(LapseClass::CursorUnconfirmed)
            }
        );
    }

    #[test]
    fn a_cursor_replay_lost_before_ready_is_resumed_from_the_replayed_cursor() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + SECOND);
        open_planned(&mut follower, start + SECOND);
        assert_eq!(
            feed(&mut follower, frame("c2", &["x.txt"]), start + SECOND).1,
            ["x.txt"]
        );
        assert!(!follower.on_end(End::Closed, start + SECOND * 2));
        assert_eq!(
            open_planned(&mut follower, start + SECOND * 3),
            Resume::Cursor("c2".into())
        );
        // Nothing is repeated: the Hub replays what follows `c2`.
        assert_eq!(
            feed(&mut follower, ready("c2"), start + SECOND * 3),
            (Flow::Ready, vec![])
        );
    }

    #[test]
    fn a_refusal_is_forgotten_when_the_cursor_changes() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + SECOND);
        // A resume replays a frame and is lost before `ready`; the replayed
        // cursor is refused next.
        open_planned(&mut follower, start + SECOND);
        feed(&mut follower, frame("c2", &["x.txt"]), start + SECOND);
        follower.on_end(End::Closed, start + SECOND);
        open_planned(&mut follower, start + SECOND * 2);
        follower.on_end(End::Reset, start + SECOND * 2);
        assert_eq!(
            follower.plan(start + SECOND * 2),
            Plan::Live {
                lapse: Some(LapseClass::CursorRefused)
            }
        );
        // The refusal belongs to `c2`. A new stream's cursor is sent again.
        open_planned(&mut follower, start + SECOND * 2);
        feed(&mut follower, ready("c5"), start + SECOND * 2);
        follower.on_end(End::Closed, start + SECOND * 3);
        assert_eq!(follower.plan(start + SECOND * 3), Plan::Cursor("c5".into()));
    }

    #[test]
    fn a_parameterless_first_open_sends_no_lapse() {
        let start = Instant::now();
        let mut follower = Follower::new();
        // A first open that fails is retried without owing anything.
        follower.opened(&Resume::Live, start);
        follower.on_end(End::Closed, start);
        assert_eq!(follower.plan(start + SECOND), Plan::Live { lapse: None });
        follower.opened(&Resume::Live, start + SECOND);
        assert_eq!(
            feed(&mut follower, ready("c0"), start + SECOND),
            (Flow::Ready, vec![])
        );
        assert_eq!(follower.deadline(), None);
    }

    #[test]
    fn the_lapse_follows_the_new_ready() {
        let start = Instant::now();
        let mut follower = established(start);
        let end = start + MINUTE * 20;
        follower.on_end(End::Reconnect, end);
        open_planned(&mut follower, end);
        // An attempt that fails before `ready` reports nothing, and the
        // `Lapsed` stays owed.
        assert_eq!(
            feed(&mut follower, frame("c8", &["old.txt"]), end),
            (Flow::Continue, vec![])
        );
        follower.on_end(End::Closed, end);
        open_planned(&mut follower, end + SECOND);
        assert_eq!(
            feed(&mut follower, ready("c1"), end + SECOND),
            (Flow::Ready, vec!["Lapsed".to_string()])
        );
    }

    #[test]
    fn nothing_is_delivered_twice_across_a_resume() {
        let start = Instant::now();
        let mut follower = established(start);
        let mut delivered = Vec::new();
        delivered.extend(feed(&mut follower, frame("c1", &["a.txt"]), start).1);
        delivered.extend(feed(&mut follower, frame("c2", &["b.txt"]), start).1);
        follower.on_end(End::Closed, start + SECOND);
        assert_eq!(
            open_planned(&mut follower, start + SECOND),
            Resume::Cursor("c2".into()),
            "the resume names the last frame received, so the replay starts after it"
        );
        delivered.extend(feed(&mut follower, frame("c3", &["c.txt"]), start + SECOND).1);
        delivered.extend(feed(&mut follower, ready("c3"), start + SECOND).1);
        delivered.extend(feed(&mut follower, frame("c4", &["d.txt"]), start + SECOND).1);
        assert_eq!(delivered, ["a.txt", "b.txt", "c.txt", "d.txt"]);
    }

    #[test]
    fn a_reconnect_frame_ends_the_session_and_its_cursor_is_not_adopted() {
        let start = Instant::now();
        let mut follower = established(start);
        // The frame's own cursor never reaches the follower: the decoder
        // drops it.
        assert_eq!(
            feed(&mut follower, FeedEvent::Reconnect, start + SECOND),
            (Flow::Ended(End::Reconnect), vec![])
        );
        assert!(!follower.on_end(End::Reconnect, start + SECOND));
        assert_eq!(follower.plan(start + SECOND), Plan::Cursor("c0".into()));
    }

    #[test]
    fn an_unreadable_frame_is_not_resumed_and_lapses_after_the_next_ready() {
        let start = Instant::now();
        let mut follower = established(start);
        assert!(!follower.on_end(End::Unreadable, start + SECOND));
        assert_eq!(
            follower.plan(start + SECOND),
            Plan::Live {
                lapse: Some(LapseClass::UnreadableFrame)
            }
        );
        open_planned(&mut follower, start + SECOND * 2);
        assert_eq!(
            feed(&mut follower, ready("c1"), start + SECOND * 2),
            (Flow::Ready, vec!["Lapsed".to_string()])
        );
        // The next end resumes by cursor again.
        follower.on_end(End::Closed, start + SECOND * 3);
        assert_eq!(follower.plan(start + SECOND * 3), Plan::Cursor("c1".into()));
    }

    #[test]
    fn a_ready_without_a_cursor_is_reopened_parameterless_and_lapses() {
        let start = Instant::now();
        let mut follower = Follower::new();
        follower.opened(&Resume::Live, start);
        assert_eq!(
            feed(&mut follower, FeedEvent::Ready { cursor: None }, start),
            (Flow::Ready, vec![])
        );
        follower.on_end(End::Closed, start + SECOND);
        assert_eq!(
            follower.plan(start + SECOND),
            Plan::Live {
                lapse: Some(LapseClass::NoCursor)
            }
        );
    }

    #[test]
    fn an_unknown_change_delivers_the_readable_entries_then_lapses_and_takes_the_cursor() {
        let start = Instant::now();
        let mut follower = established(start);
        assert_eq!(
            feed(&mut follower, unknown_frame("c1", &["d/x"]), start),
            (
                Flow::Continue,
                vec!["d/x".to_string(), "Lapsed".to_string()]
            )
        );
        follower.on_end(End::Closed, start + SECOND);
        assert_eq!(follower.plan(start + SECOND), Plan::Cursor("c1".into()));
    }

    #[test]
    fn unknown_changes_inside_the_hold_send_one_lapse_when_it_ends() {
        let start = Instant::now();
        let mut follower = established(start);
        assert_eq!(
            feed(&mut follower, unknown_frame("c1", &[]), start).1,
            ["Lapsed"]
        );
        assert_eq!(follower.deadline(), None, "nothing is pending yet");
        for step in 1..=3 {
            assert_eq!(
                feed(
                    &mut follower,
                    unknown_frame(&format!("c1{step}"), &["a.txt"]),
                    start + SECOND * step
                )
                .1,
                ["a.txt"],
                "inside the hold an unknown change sends nothing of its own"
            );
        }
        assert_eq!(follower.deadline(), Some(start + UNKNOWN_LAPSE_HOLD));
        let mut out = Vec::new();
        follower.on_deadline(start + UNKNOWN_LAPSE_HOLD, &mut out);
        assert_eq!(names(out), ["Lapsed"]);
        // A new hold started with that `Lapsed`.
        assert_eq!(
            feed(
                &mut follower,
                unknown_frame("c20", &[]),
                start + UNKNOWN_LAPSE_HOLD + SECOND
            )
            .1,
            Vec::<String>::new()
        );
        assert_eq!(follower.deadline(), Some(start + UNKNOWN_LAPSE_HOLD * 2));
        // A hold that ends with nothing pending sends nothing, and the next
        // unknown change reports at once.
        let mut follower = established(start);
        feed(&mut follower, unknown_frame("c1", &[]), start);
        let mut out = Vec::new();
        follower.on_deadline(start + UNKNOWN_LAPSE_HOLD, &mut out);
        assert!(out.is_empty());
        assert_eq!(
            feed(
                &mut follower,
                unknown_frame("c2", &[]),
                start + UNKNOWN_LAPSE_HOLD + SECOND
            )
            .1,
            ["Lapsed"]
        );
    }

    #[test]
    fn another_lapse_clears_a_pending_unknown_lapse() {
        let start = Instant::now();
        let mut follower = established(start);
        feed(&mut follower, unknown_frame("c1", &[]), start);
        feed(&mut follower, unknown_frame("c2", &[]), start + SECOND);
        assert!(follower.deadline().is_some());
        // The stream is refused and reopened; that reopen's `Lapsed` covers
        // the pending unknown change.
        follower.on_end(End::Closed, start + SECOND * 2);
        open_planned(&mut follower, start + SECOND * 2);
        follower.on_end(End::Reset, start + SECOND * 2);
        open_planned(&mut follower, start + SECOND * 2);
        assert_eq!(
            feed(&mut follower, ready("c3"), start + SECOND * 2).1,
            ["Lapsed"]
        );
        assert_eq!(follower.deadline(), None);
        let mut out = Vec::new();
        follower.on_deadline(start + UNKNOWN_LAPSE_HOLD, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn an_outage_past_a_minute_lapses_once() {
        let start = Instant::now();
        let mut follower = established(start);
        assert_eq!(follower.deadline(), None, "an open stream owes nothing");
        let lost = start + MINUTE;
        follower.on_end(End::Closed, lost);
        assert_eq!(follower.deadline(), Some(lost + DOWN_LAPSE_AFTER));
        let mut out = Vec::new();
        follower.on_deadline(lost + DOWN_LAPSE_AFTER - SECOND, &mut out);
        assert!(out.is_empty());
        // Failed attempts in between do not restart the minute.
        open_planned(&mut follower, lost + SECOND * 30);
        follower.on_end(End::Closed, lost + SECOND * 31);
        assert_eq!(follower.deadline(), Some(lost + DOWN_LAPSE_AFTER));
        follower.on_deadline(lost + DOWN_LAPSE_AFTER, &mut out);
        assert_eq!(names(std::mem::take(&mut out)), ["Lapsed"]);
        assert_eq!(follower.deadline(), None);
        follower.on_deadline(lost + DOWN_LAPSE_AFTER * 3, &mut out);
        assert!(out.is_empty(), "one notice per outage");
    }

    #[test]
    fn a_resumed_recovery_after_an_outage_lapse_does_not_lapse_again() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + SECOND);
        let mut out = Vec::new();
        follower.on_deadline(start + SECOND + DOWN_LAPSE_AFTER, &mut out);
        assert_eq!(names(out), ["Lapsed"]);
        let back = start + MINUTE * 5;
        assert_eq!(
            open_planned(&mut follower, back),
            Resume::Cursor("c0".into())
        );
        assert_eq!(
            feed(&mut follower, frame("c1", &["missed.txt"]), back).1,
            ["missed.txt"]
        );
        assert_eq!(
            feed(&mut follower, ready("c1"), back),
            (Flow::Ready, vec![])
        );
        // The next outage is a new one.
        follower.on_end(End::Closed, back + SECOND);
        assert_eq!(follower.deadline(), Some(back + SECOND + DOWN_LAPSE_AFTER));
    }

    #[test]
    fn a_parameterless_recovery_after_an_outage_lapse_lapses_again() {
        let start = Instant::now();
        let mut follower = established(start);
        follower.on_end(End::Closed, start + SECOND);
        let mut out = Vec::new();
        follower.on_deadline(start + SECOND + DOWN_LAPSE_AFTER, &mut out);
        assert_eq!(names(out), ["Lapsed"]);
        let back = start + MINUTE * 30;
        assert_eq!(open_planned(&mut follower, back), Resume::Live);
        assert_eq!(
            feed(&mut follower, ready("c1"), back),
            (Flow::Ready, vec!["Lapsed".to_string()])
        );
    }

    #[test]
    fn a_lapse_owed_across_a_resume_by_cursor_follows_its_ready() {
        let start = Instant::now();
        let mut follower = established(start);
        feed(&mut follower, frame("c1", &["a.txt"]), start);
        // An event of that frame was dropped: the cursor is already past it.
        follower.owe_lapse(LapseClass::TokenReplaced);
        assert!(follower.on_end(End::Rotated, start), "reopened at once");
        assert_eq!(
            open_planned(&mut follower, start),
            Resume::Cursor("c1".into())
        );
        assert_eq!(
            feed(&mut follower, frame("c2", &["b.txt"]), start).1,
            ["b.txt"],
            "the replay is delivered before the stream is live"
        );
        assert_eq!(
            feed(&mut follower, ready("c2"), start),
            (Flow::Ready, vec!["Lapsed".to_string()])
        );
        // It is owed once.
        follower.on_end(End::Closed, start);
        open_planned(&mut follower, start);
        assert_eq!(
            feed(&mut follower, ready("c2"), start),
            (Flow::Ready, vec![])
        );
    }

    #[test]
    fn a_lapse_asked_for_on_a_live_stream_is_reported_at_once_and_otherwise_after_ready() {
        let start = Instant::now();
        let mut follower = established(start);
        let mut out = Vec::new();
        follower.lapse_when_live(LapseClass::TokenReplaced, &mut out);
        assert_eq!(names(std::mem::take(&mut out)), ["Lapsed"]);

        follower.on_end(End::Closed, start);
        follower.lapse_when_live(LapseClass::TokenReplaced, &mut out);
        assert!(out.is_empty(), "no stream is live");
        open_planned(&mut follower, start);
        follower.lapse_when_live(LapseClass::TokenReplaced, &mut out);
        assert!(out.is_empty(), "the stream is not ready yet");
        assert_eq!(
            feed(&mut follower, ready("c0"), start),
            (Flow::Ready, vec!["Lapsed".to_string()]),
            "asked for twice, owed once"
        );
    }
}
