// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Interpreter binding finalization, available only with `binding-lifecycle`.
//!
//! These irreversible controls belong to the binding that owns interpreter
//! shutdown. They affect the current linked image and are not general host APIs.
//! The admission gate is crate-private, including within this module, even
//! when Cargo unifies this feature into a consumer's dependency graph. Python
//! invokes it through a private function-pointer slot resolved at final linkage,
//! outside the cdylib's dynamic exports and the public Rust API:
//!
//! ```compile_fail,E0603
//! ovstorage_plugin::consume_v2::close_foreign_call_admission();
//! ```
//!
//! ```compile_fail,E0425
//! ovstorage_plugin::close_foreign_call_admission();
//! ```
//!
//! ```compile_fail,E0603
//! ovstorage_plugin::binding_lifecycle::close_foreign_call_admission();
//! ```

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Binding-owned Rust lifecycle tickets; not part of the plugin ABI.
/// cbindgen:ignore
static EXPORTS: Mutex<BTreeMap<usize, ExportTicket>> = Mutex::new(BTreeMap::new());
/// Includes tickets removed from the map while their drop slot is executing.
/// cbindgen:ignore
static PENDING_EXPORTS: AtomicUsize = AtomicUsize::new(0);
/// Drop slots already entered, excluding handles retained by live owners.
/// cbindgen:ignore
static ACTIVE_EXPORT_DROPS: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct ExportTicket {
    dropping: bool,
}

impl Drop for ExportTicket {
    fn drop(&mut self) {
        if self.dropping {
            ACTIVE_EXPORT_DROPS.fetch_sub(1, Ordering::AcqRel);
        }
        PENDING_EXPORTS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn register_export(state: *mut core::ffi::c_void) {
    PENDING_EXPORTS.fetch_add(1, Ordering::AcqRel);
    let ticket = ExportTicket { dropping: false };
    EXPORTS
        .lock()
        .expect("binding export mutex poisoned")
        .insert(state as usize, ticket);
}

/// Claim before freeing the state allocation, whose address may be reused.
/// Same-image import recovers the Arc without entering a producer drop slot.
pub(crate) fn take_export(state: *mut core::ffi::c_void) -> Option<ExportTicket> {
    EXPORTS
        .lock()
        .expect("binding export mutex poisoned")
        .remove(&(state as usize))
}

/// Claim a drop slot's ticket and keep it active until destruction completes.
pub(crate) fn take_export_for_drop(state: *mut core::ffi::c_void) -> Option<ExportTicket> {
    take_export_for_drop_with(state, || {})
}

fn take_export_for_drop_with(
    state: *mut core::ffi::c_void,
    before_count: impl FnOnce(),
) -> Option<ExportTicket> {
    let mut exports = EXPORTS.lock().expect("binding export mutex poisoned");
    exports.remove(&(state as usize)).map(|mut ticket| {
        before_count();
        ACTIVE_EXPORT_DROPS.fetch_add(1, Ordering::AcqRel);
        ticket.dropping = true;
        ticket
    })
}

/// Exported handles retained by consumers, including drop slots in progress.
///
/// Active in release builds when the binding opts into this interface. An
/// export held by another linked image remains counted until that image calls
/// this producer's drop slot and the drop completes. Same-image import releases
/// its ticket when it recovers the original Arc. This observes host exports,
/// not arbitrary calls or retirements in another image, and a zero snapshot
/// does not prevent subsequent exports.
pub fn pending_exports() -> usize {
    PENDING_EXPORTS.load(Ordering::Acquire)
}

/// Host export drop slots currently executing, in debug and release builds.
///
/// Retained handles are not teardown in progress and do not make a shutdown
/// fence wait. This observes another image's retirement once it enters the
/// host drop slot; a zero snapshot cannot rule out a drop starting later.
/// The binding must refuse late interpreter attachment independently.
pub fn exports_dropping() -> usize {
    // Serialize the sample with claiming a ticket and marking its drop active.
    let _exports = EXPORTS.lock().expect("binding export mutex poisoned");
    ACTIVE_EXPORT_DROPS.load(Ordering::Acquire)
}

/// Permanently refuse new foreign Layer calls before interpreter finalization.
///
/// Only the binding that owns shutdown may call this. It must then wait for
/// existing calls and retirements with [`crate::wait_for_foreign_teardown`]
/// before finalizing its interpreter. The gate does not reopen.
pub(crate) fn close_foreign_call_admission() {
    crate::consume_v2::close_foreign_call_admission();
}

unsafe extern "Rust" {
    /// Private function-pointer slot resolved inside the binding's linked image.
    /// This is not a plugin ABI global.
    /// cbindgen:ignore
    #[link_name = "__ovstorage_python_close_foreign_call_admission"]
    static CLOSE_FOREIGN_CALL_ADMISSION: fn();
}

// Define the pointer as an assembler symbol so it can satisfy the binding's
// link reference without entering rustc's cdylib export list. `export_name` on
// a Rust definition also publishes it to dynamic lookup. `sym` supplies each
// target's symbol spelling; the aligned slot holds the same-build Rust fn().
// Writable .data is intentional for portability across ELF, Mach-O, and COFF
// assemblers. Rust accesses the slot immutably; hiding its dynamic export is
// API hygiene, not isolation from native code running in the same process.
#[cfg(target_pointer_width = "64")]
core::arch::global_asm!(
    ".data",
    ".p2align 3",
    ".globl {entry}",
    "{entry}:",
    ".quad {gate}",
    ".text",
    entry = sym CLOSE_FOREIGN_CALL_ADMISSION,
    gate = sym close_foreign_call_admission,
);
#[cfg(target_pointer_width = "32")]
core::arch::global_asm!(
    ".data",
    ".p2align 2",
    ".globl {entry}",
    "{entry}:",
    ".long {gate}",
    ".text",
    entry = sym CLOSE_FOREIGN_CALL_ADMISSION,
    gate = sym close_foreign_call_admission,
);

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn export_drop_snapshot_waits_for_ticket_claim() {
        // Isolate the image-wide account from other tests' export activity.
        const CHILD: &str = "OVSTORAGE_EXPORT_DROP_SNAPSHOT_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "binding_lifecycle::tests::export_drop_snapshot_waits_for_ticket_claim",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "export snapshot child failed: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }

        const BUDGET: Duration = Duration::from_secs(5);
        let mut state = 0_u8;
        let address = (&raw mut state) as usize;
        register_export(address as *mut core::ffi::c_void);
        let (claimed_tx, claimed_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let claim = std::thread::spawn(move || {
            take_export_for_drop_with(address as *mut core::ffi::c_void, || {
                assert!(matches!(
                    EXPORTS.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                claimed_tx.send(()).unwrap();
                release_rx.recv_timeout(BUDGET).unwrap();
            })
            .expect("registered export ticket")
        });
        claimed_rx.recv_timeout(BUDGET).unwrap();

        let (started_tx, started_rx) = mpsc::channel();
        let (snapshot_tx, snapshot_rx) = mpsc::channel();
        let sample = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            snapshot_tx.send(exports_dropping()).unwrap();
        });
        started_rx.recv_timeout(BUDGET).unwrap();
        assert_eq!(
            snapshot_rx.recv_timeout(Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "snapshot must wait until the claimed drop is counted",
        );
        release_tx.send(()).unwrap();
        let ticket = claim.join().unwrap();
        assert_eq!(snapshot_rx.recv_timeout(BUDGET).unwrap(), 1);
        sample.join().unwrap();
        assert_eq!(pending_exports(), 1);
        drop(ticket);
        assert_eq!(exports_dropping(), 0);
        assert_eq!(pending_exports(), 0);
    }
}
