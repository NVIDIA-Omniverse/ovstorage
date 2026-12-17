// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The rule by which an answer the Hub can give for a moment (a deploy, an
//! edge that does not know the route) becomes a terminal error only once it
//! has persisted. One [`Persistence`] is kept per connection, so a watch
//! opened after the rule confirmed a class meets that class at once.

use tokio::time::Instant;

use super::{PERSIST_CONFIRM_AFTER, PERSIST_CONFIRM_ANSWERS, PERSIST_FORGET_AFTER};

/// The classes of answer that are retried like an outage until they persist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stuck {
    /// The events route did not answer as a feed.
    NotServed,
    /// The bucket answers as missing, or as moved.
    Gone,
    /// A session ended on a frame the plugin cannot read.
    Unreadable,
}

/// Consecutive answers of one class. The class is confirmed when at least
/// [`PERSIST_CONFIRM_ANSWERS`] have come and at least
/// [`PERSIST_CONFIRM_AFTER`] lies between the first and the latest, with no
/// healthy session between them.
#[derive(Debug, Default)]
pub(crate) struct Persistence {
    run: Option<Run>,
}

#[derive(Debug)]
struct Run {
    class: Stuck,
    first: Instant,
    latest: Instant,
    answers: u32,
    confirmed: bool,
}

impl Persistence {
    /// Record one answer of `class` at `now`. Returns whether the class is
    /// now confirmed. An answer of another class, or one that follows the
    /// previous by more than [`PERSIST_FORGET_AFTER`] while the class is
    /// unconfirmed, starts a new count.
    pub(crate) fn note(&mut self, class: Stuck, now: Instant) -> bool {
        let continues = self.run.as_ref().is_some_and(|run| {
            run.class == class
                && (run.confirmed || now.duration_since(run.latest) <= PERSIST_FORGET_AFTER)
        });
        if !continues {
            self.run = Some(Run {
                class,
                first: now,
                latest: now,
                answers: 0,
                confirmed: false,
            });
        }
        let run = self.run.as_mut().expect("a run was just ensured");
        run.answers = run.answers.saturating_add(1);
        run.latest = now;
        if run.answers >= PERSIST_CONFIRM_ANSWERS
            && run.latest.duration_since(run.first) >= PERSIST_CONFIRM_AFTER
        {
            run.confirmed = true;
        }
        run.confirmed
    }

    /// A session stayed healthy: whatever was being counted is forgotten.
    pub(crate) fn healthy(&mut self) {
        self.run = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn four_answers_or_four_minutes_do_not_confirm() {
        let start = Instant::now();
        // Four answers over ten minutes.
        let mut persistence = Persistence::default();
        for step in 0..4 {
            assert!(!persistence.note(Stuck::NotServed, start + MINUTE * 3 * step));
        }
        // Many answers inside four minutes.
        let mut persistence = Persistence::default();
        for step in 0..=24 {
            assert!(!persistence.note(Stuck::NotServed, start + Duration::from_secs(10) * step));
        }
    }

    #[test]
    fn five_answers_over_five_minutes_confirm() {
        let start = Instant::now();
        let mut persistence = Persistence::default();
        for step in 0..4 {
            assert!(!persistence.note(Stuck::Gone, start + MINUTE * step));
        }
        // The fifth answer, but only four minutes and 59 seconds in.
        assert!(!persistence.note(Stuck::Gone, start + MINUTE * 5 - Duration::from_secs(1)));
        assert!(persistence.note(Stuck::Gone, start + MINUTE * 5));
    }

    #[test]
    fn a_healthy_session_clears_the_count() {
        let start = Instant::now();
        let mut persistence = Persistence::default();
        for step in 0..4 {
            persistence.note(Stuck::Unreadable, start + MINUTE * step);
        }
        persistence.healthy();
        assert!(!persistence.note(Stuck::Unreadable, start + MINUTE * 5));
        assert!(!persistence.note(Stuck::Unreadable, start + MINUTE * 6));
    }

    #[test]
    fn answers_half_an_hour_apart_start_again() {
        let start = Instant::now();
        let mut persistence = Persistence::default();
        for step in 0..4 {
            persistence.note(Stuck::NotServed, start + MINUTE * step);
        }
        // More than thirty minutes after the fourth: a new count of one.
        let later = start + MINUTE * 3 + PERSIST_FORGET_AFTER + Duration::from_secs(1);
        assert!(!persistence.note(Stuck::NotServed, later));
        for step in 1..4 {
            assert!(!persistence.note(Stuck::NotServed, later + MINUTE * step));
        }
        assert!(persistence.note(Stuck::NotServed, later + MINUTE * 5));
    }

    #[test]
    fn a_different_class_starts_again() {
        let start = Instant::now();
        let mut persistence = Persistence::default();
        for step in 0..4 {
            persistence.note(Stuck::NotServed, start + MINUTE * 2 * step);
        }
        assert!(!persistence.note(Stuck::Gone, start + MINUTE * 8));
        assert!(!persistence.note(Stuck::NotServed, start + MINUTE * 9));
    }

    #[test]
    fn a_confirmed_class_stays_confirmed_until_a_healthy_session() {
        let start = Instant::now();
        let mut persistence = Persistence::default();
        for step in 0..5 {
            persistence.note(Stuck::NotServed, start + MINUTE * 2 * step);
        }
        assert!(persistence.note(Stuck::NotServed, start + MINUTE * 9));
        // Hours later the next open still meets the confirmed class.
        assert!(persistence.note(Stuck::NotServed, start + MINUTE * 600));
        persistence.healthy();
        assert!(!persistence.note(Stuck::NotServed, start + MINUTE * 601));
    }
}
