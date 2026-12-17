// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::{FORMAT_DIR, parse_format_name};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    sync::Mutex,
};

/// Last budget observed by this handle.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetState {
    Absent,
    Invalid,
    /// Valid record without a distinct format directory to enforce it.
    Void {
        bytes: u64,
        format: String,
    },
    InForce {
        bytes: u64,
        format: String,
    },
}

pub(crate) enum LimitRecord {
    Absent,
    Invalid,
    Recorded(u64),
}

fn window(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO must never stall an opener holding the index writer lock.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = match options.open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    let metadata = file.metadata()?;
    if metadata.is_dir() {
        return Err(io::ErrorKind::IsADirectory.into());
    }
    if !metadata.is_file() {
        return Ok(Some(Vec::new()));
    }
    let mut data = Vec::new();
    file.take(4096).read_to_end(&mut data)?;
    data.truncate(data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1));
    Ok(Some(data))
}

fn parse(data: &[u8], budget: bool) -> Option<(u64, Option<&str>)> {
    let mut bytes = None;
    let mut format = None;
    for line in data.split(|&b| b == b'\n') {
        let n = line
            .iter()
            .take_while(|&&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            .count();
        let (name, rest) = line.split_at(n);
        match name {
            b"bytes" => {
                let v = rest.strip_prefix(b": ")?;
                if bytes.is_some()
                    || !(1..=20).contains(&v.len())
                    || !v.iter().all(u8::is_ascii_digit)
                    || (v[0] == b'0' && v.len() > 1)
                {
                    return None;
                }
                bytes = Some(std::str::from_utf8(v).ok()?.parse().ok()?);
            }
            b"format" if budget => {
                let v = std::str::from_utf8(rest.strip_prefix(b": ")?).ok()?;
                parse_format_name(v)?;
                if format.replace(v).is_some() {
                    return None;
                }
            }
            _ => {}
        }
    }
    if budget {
        format?;
    }
    Some((bytes?, format))
}

pub(crate) fn read_limit_record(store_dir: &Path) -> io::Result<LimitRecord> {
    let Some(data) = window(&store_dir.join("limit"))? else {
        return Ok(LimitRecord::Absent);
    };
    Ok(match parse(&data, false) {
        Some((bytes, _)) => LimitRecord::Recorded(bytes),
        None => LimitRecord::Invalid,
    })
}

pub(crate) fn read_budget(
    store_dir: &Path,
    configured_root: &Path,
) -> io::Result<(BudgetState, Vec<u8>)> {
    let Some(data) = window(&store_dir.join("budget"))? else {
        return Ok((BudgetState::Absent, vec![]));
    };
    let state = match parse(&data, true) {
        Some((bytes, Some(name))) => {
            let format = name.to_owned();
            if name != FORMAT_DIR && configured_root.join(name).is_dir() {
                BudgetState::InForce { bytes, format }
            } else {
                BudgetState::Void { bytes, format }
            }
        }
        _ => BudgetState::Invalid,
    };
    Ok((state, data))
}

#[derive(Default)]
pub(crate) struct Budget(Mutex<Observation>);
struct Observation {
    state: BudgetState,
    invalid: Option<Vec<u8>>,
    failed: bool,
}
impl Default for Observation {
    fn default() -> Self {
        Self {
            state: BudgetState::Absent,
            invalid: None,
            failed: false,
        }
    }
}

impl Budget {
    pub(crate) fn refresh(&self, store: &Path, root: &Path) -> BudgetState {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match read_budget(store, root) {
            Ok((state, window)) => {
                last.failed = false;
                if state == BudgetState::Invalid {
                    if last.invalid.as_ref() != Some(&window) {
                        last.invalid = Some(window);
                        tracing::warn!(path=%store.join("budget").display(),"cache budget file is invalid; no budget applies");
                    }
                } else {
                    last.invalid = None;
                }
                last.state = state;
            }
            Err(error) => {
                last.invalid = None;
                if !last.failed {
                    last.failed = true;
                    tracing::warn!(path=%store.join("budget").display(),%error,"cache budget file could not be read; keeping the last budget");
                }
            }
        }
        last.state.clone()
    }

    pub(crate) fn report(&self, max_bytes: Option<u64>) {
        let last = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let BudgetState::InForce { bytes, format } = &last.state
            && max_bytes.is_none_or(|max| *bytes < max)
        {
            tracing::info!(cache.budget_bytes=*bytes,cache.budget_format=%format,max_bytes,"cache budget in force");
        }
    }
}

impl BudgetState {
    pub(crate) fn effective_limit(&self, max: Option<u64>) -> Option<u64> {
        match *self {
            Self::InForce { bytes, .. } => Some(max.map_or(bytes, |n| n.min(bytes))),
            _ => max,
        }
    }
}

fn write_limit(store: &Path, bytes: u64) -> io::Result<()> {
    let owner = crate::lease::new_owner_id(std::process::id(), store);
    let suffix = owner.split_once('_').expect("owner id has a nonce").1;
    let tmp = store.join(format!("limit.{suffix}.tmp"));
    let mut file = File::create_new(&tmp)?;
    let result = writeln!(file, "bytes: {bytes}").and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&tmp, store.join("limit")));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub(crate) fn record_limit(
    conn: &rusqlite::Connection,
    store: &Path,
    bytes: u64,
    defaulted: bool,
) -> io::Result<()> {
    update_limit(
        conn,
        store,
        bytes,
        defaulted,
        read_limit_record,
        write_limit,
    )
}

fn update_limit(
    conn: &rusqlite::Connection,
    store: &Path,
    bytes: u64,
    defaulted: bool,
    read: impl FnOnce(&Path) -> io::Result<LimitRecord>,
    publish: impl FnOnce(&Path, u64) -> io::Result<()>,
) -> io::Result<()> {
    // Serialize each read and rename with other openers of this index.
    let _guard =
        rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
            .map_err(io::Error::other)?;
    if let Ok(LimitRecord::Recorded(previous)) = read(store)
        && (defaulted || bytes == previous)
    {
        return Ok(());
    }
    publish(store, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_writer_cannot_publish_between_the_limit_read_and_rename() {
        let store = tempfile::tempdir().unwrap();
        let db = store.path().join("index.sqlite");
        let first = rusqlite::Connection::open(&db).unwrap();
        let second = rusqlite::Connection::open(&db).unwrap();
        second.busy_timeout(std::time::Duration::ZERO).unwrap();
        let checks = std::cell::Cell::new(0);
        let check_writer = || {
            let error = second.execute_batch("BEGIN IMMEDIATE").unwrap_err();
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            checks.set(checks.get() + 1);
        };
        update_limit(
            &first,
            store.path(),
            7,
            true,
            |path| {
                check_writer();
                read_limit_record(path)
            },
            |path, bytes| {
                check_writer();
                write_limit(path, bytes)
            },
        )
        .unwrap();
        assert_eq!(checks.get(), 2);
        record_limit(&second, store.path(), 5, false).unwrap();
        assert_eq!(
            fs::read_to_string(store.path().join("limit")).unwrap(),
            "bytes: 5\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_limit_fifo_without_a_writer_is_invalid() {
        use std::os::unix::ffi::OsStrExt;
        let store = tempfile::tempdir().unwrap();
        let path = store.path().join("limit");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name holds a live, terminated pathname.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let dir = store.path().to_owned();
        let reader = std::thread::spawn(move || {
            tx.send(read_limit_record(&dir)).unwrap();
        });
        let result = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        reader.join().unwrap();
        assert!(matches!(result.unwrap(), LimitRecord::Invalid));
    }
}
