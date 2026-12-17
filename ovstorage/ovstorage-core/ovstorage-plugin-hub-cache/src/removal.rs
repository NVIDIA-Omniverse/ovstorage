// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Ordering a repair's removal of a hub entry against every delegate of that
//! entry this process serves.
//!
//! The hub removes an entry only once no reader holds it, but it counts only
//! live leases: a lease whose connection ended is gone from the hub until the
//! lease keeper opens the key again (see `crate::lease`). A removal the hub
//! processes in that window deletes a file a delegate still names. That
//! window belongs to every client of the hub, not to one wrapper: wrappers
//! built separately have their own clients, connections and lease keepers,
//! and lose their connections independently. So the bookkeeping here is
//! process-wide, and it is keyed by the entry's local file, which every
//! client of one hub is handed for the same entry, whatever endpoint string
//! it was configured with.
//!
//! Two rules, checked under one lock, keep a delegate from naming a file a
//! removal deleted:
//!
//! - A removal begins only while no delegate of the file is pinned and no
//!   other removal of it is in flight ([`Removal::begin`]).
//! - A delegate is pinned ([`Opening::pin`]) only if no removal of its file
//!   is in flight or ended after the serve opened the entry. Whether the
//!   serve's lease is live does not enter into it: the client learns that
//!   the hub dropped a connection only after the hub did, so a lease the
//!   client still reports live is no proof the hub kept the entry.
//!
//! A removal is in flight from [`Removal::begin`] until its holder ends it
//! ([`Removal::end`]), which it does once the hub is done with the request:
//! it answered, or it closed the connection the request travelled on
//! ([`ovstorage_hub_client::SubmittedRemove::settled`]). A caller that stops
//! waiting, or a client that gives up on the connection, does not end it,
//! since the hub may still act on a frame it holds. Neither does a holder
//! that goes away without learning that the hub is done, or a client that
//! can no longer learn it: the file then stays fenced for the rest of the
//! process, and its entry is served by the inner layer.
//!
//! A serve that is refused falls back to the inner layer, as for any entry
//! that cannot be served. Holders in other processes are the hub's to count:
//! their leases are live, or are lost by their own keepers' rules.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard};

use ovstorage_hub_client::ReadHandle;

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct Registry {
    /// How many removals have ended. An [`Opening`]'s epoch is this count
    /// when it was taken.
    ended: u64,
    /// The epochs of serves that may still pin a delegate, with how many
    /// serves took each.
    opening: BTreeMap<u64, usize>,
    /// The files with a pinned delegate or a removal in flight.
    files: HashMap<PathBuf, FileState>,
    /// When the last removal of a file ended, kept while a serve that opened
    /// before that may still pin a delegate of it.
    removed: HashMap<PathBuf, u64>,
}

#[derive(Default)]
struct FileState {
    delegates: usize,
    removing: bool,
}

impl Registry {
    /// Forgets the removals no serve still in flight opened before.
    fn prune_removed(&mut self) {
        let oldest = self.opening.keys().next().copied();
        self.removed
            .retain(|_, end| oldest.is_some_and(|epoch| *end > epoch));
    }

    /// Forgets `path` once nothing is pinned to it or removing it.
    fn release_file(&mut self, path: &Path) {
        if self
            .files
            .get(path)
            .is_some_and(|state| state.delegates == 0 && !state.removing)
        {
            self.files.remove(path);
        }
    }
}

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A serve that is about to open a hub entry and may pin a delegate of it.
/// Taken before the open, so the epoch precedes anything the open returns.
pub(crate) struct Opening {
    epoch: u64,
}

impl Opening {
    pub(crate) fn begin() -> Self {
        let mut registry = registry();
        let epoch = registry.ended;
        *registry.opening.entry(epoch).or_default() += 1;
        Self { epoch }
    }

    /// Pins a delegate of the file `handle` leases, or refuses when a
    /// removal may have deleted that file since this serve opened it, or may
    /// still delete it (see the module docs).
    pub(crate) fn pin(self, handle: &ReadHandle) -> Option<DelegatePin> {
        let path = handle.path();
        let mut registry = registry();
        if registry.files.get(path).is_some_and(|state| state.removing)
            || registry
                .removed
                .get(path)
                .is_some_and(|end| *end > self.epoch)
        {
            return None;
        }
        registry
            .files
            .entry(path.to_path_buf())
            .or_default()
            .delegates += 1;
        Some(DelegatePin {
            path: path.to_path_buf(),
        })
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        let mut registry = registry();
        if let Some(count) = registry.opening.get_mut(&self.epoch) {
            *count -= 1;
            if *count == 0 {
                registry.opening.remove(&self.epoch);
            }
        }
        registry.prune_removed();
    }
}

/// A lease a serve opened, with the [`Opening`] it took before the open.
pub(crate) struct Opened {
    pub(crate) handle: ReadHandle,
    pub(crate) opening: Opening,
}

/// A delegate's claim on its file, held for as long as the delegate's lease
/// guard lives. While any is held, no removal of the file begins in this
/// process.
pub(crate) struct DelegatePin {
    path: PathBuf,
}

impl Drop for DelegatePin {
    fn drop(&mut self) {
        let mut registry = registry();
        if let Some(state) = registry.files.get_mut(&self.path) {
            state.delegates -= 1;
        }
        registry.release_file(&self.path);
    }
}

/// A removal of one hub entry's file in flight. Its holder ends it once the
/// hub is done with the request, or once the request was never sent. One
/// dropped without that stays in flight: nothing has shown that the hub
/// will not act on the request.
#[must_use]
pub(crate) struct Removal {
    path: PathBuf,
}

impl Removal {
    /// Begins a removal of `path`, or refuses while a delegate of it is
    /// pinned in this process or another removal of it is in flight.
    pub(crate) fn begin(path: &Path) -> Option<Self> {
        let mut registry = registry();
        let state = registry.files.entry(path.to_path_buf()).or_default();
        if state.delegates > 0 || state.removing {
            return None;
        }
        state.removing = true;
        Some(Self {
            path: path.to_path_buf(),
        })
    }
}

impl Removal {
    /// Records that the hub is done with this removal, or never received
    /// it.
    pub(crate) fn end(self) {
        let mut registry = registry();
        registry.ended += 1;
        let end = registry.ended;
        registry.removed.insert(self.path.clone(), end);
        if let Some(state) = registry.files.get_mut(&self.path) {
            state.removing = false;
        }
        registry.release_file(&self.path);
        registry.prune_removed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_state(path: &Path) -> Option<(usize, bool)> {
        registry()
            .files
            .get(path)
            .map(|state| (state.delegates, state.removing))
    }

    /// A removal waits for every pinned delegate of its file, and a second
    /// removal of the same file waits for the first.
    #[test]
    fn a_removal_begins_only_with_no_delegate_pinned_and_no_removal_in_flight() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entry.bin");
        let removal = Removal::begin(&path).expect("nothing holds the file");
        assert!(Removal::begin(&path).is_none(), "one removal at a time");
        removal.end();
        Removal::begin(&path).expect("the first ended").end();
        assert_eq!(file_state(&path), None, "nothing is left behind");
    }

    /// A removal whose holder went away without ending it stays in flight:
    /// no delegate of the file is pinned and no further removal begins.
    #[test]
    fn a_removal_dropped_without_its_end_keeps_the_file_fenced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entry.bin");
        drop(Removal::begin(&path).expect("nothing holds the file"));
        assert_eq!(file_state(&path), Some((0, true)));
        assert!(Removal::begin(&path).is_none());
    }

    /// A serve that opened before a removal ended is refused its pin, and
    /// one that opened after it is not. The registry forgets the removal
    /// once no serve that opened before it is left.
    #[test]
    fn a_removal_refuses_the_pins_of_serves_that_opened_before_it_ended() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entry.bin");
        let before = Opening::begin();
        Removal::begin(&path).unwrap().end();
        assert!(registry().removed.contains_key(&path));
        let after = Opening::begin();
        assert!(registry().removed[&path] > before.epoch);
        assert!(registry().removed[&path] <= after.epoch);
        drop(before);
        drop(after);
        let registry = registry();
        // Other tests' serves may still be in flight and keep the record,
        // but never past the end of every serve older than it.
        if registry.opening.is_empty() {
            assert!(!registry.removed.contains_key(&path));
        }
    }
}
