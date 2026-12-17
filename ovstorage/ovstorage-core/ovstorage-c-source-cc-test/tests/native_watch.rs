// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The native change sources' contracts (`tests/cc/native_watch_*.c`). Each
//! test runs its contract alone in a child process of this binary, one at a
//! time: a failed check in the C code aborts that child, so the failure is
//! reported under the test's name with the C report (the contract, the
//! check, the expected and actual values, each watch's events and terminal),
//! and every other contract still runs and reports.

#![cfg(any(target_os = "linux", windows))]

#[macro_use]
mod isolated;

use std::env::temp_dir;
use std::ffi::{CString, c_char, c_int};
use std::fs;
use std::process::Command;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

unsafe extern "C" {
    fn ovstorage_c_source_runtime_contracts() -> c_int;
    fn ovstorage_c_source_native_watch_probe(
        directory: *const c_char,
        created_path: *const c_char,
    ) -> c_int;
    fn ovstorage_c_source_native_watch_reports_create_modify_delete() -> c_int;
    fn ovstorage_c_source_native_watch_recursive_reports_create_in_new_subdirectory() -> c_int;
    fn ovstorage_c_source_native_watch_recreated_directory_is_watched() -> c_int;
    fn ovstorage_c_source_native_watch_member_ready_after_join_scan_is_served() -> c_int;
    fn ovstorage_c_source_native_watch_deleted_directory_gives_each_member_not_found() -> c_int;
    fn ovstorage_c_source_native_watch_cancel_is_prompt() -> c_int;
    fn ovstorage_c_source_native_watch_overflow_rescans_without_loss() -> c_int;
    fn ovstorage_c_source_native_watch_watch_limit_falls_back_to_polling() -> c_int;
    fn ovstorage_c_source_native_watch_remote_filesystem_uses_polling() -> c_int;
    fn ovstorage_c_source_native_watch_disabled_by_env_uses_polling() -> c_int;
    fn ovstorage_c_source_native_watch_latency() -> c_int;
    fn ovstorage_c_source_watch_membership_churn_keeps_polling_cadence() -> c_int;
    fn ovstorage_c_source_watch_open_writer_growth_is_reported_polling() -> c_int;
    fn ovstorage_c_source_watch_open_writer_growth_is_reported_native() -> c_int;
    fn ovstorage_c_source_watch_hard_link_write_is_reported_polling() -> c_int;
    fn ovstorage_c_source_watch_hard_link_write_is_reported_native() -> c_int;
    fn ovstorage_c_source_native_watch_joiner_sees_no_change_from_a_lagging_record() -> c_int;
    fn ovstorage_c_source_watch_jail_holds_under_a_respelled_narrower_root() -> c_int;
}

#[cfg(windows)]
unsafe extern "C" {
    fn ovstorage_c_source_native_watch_windows_refused_entry_matches_listing() -> c_int;
    fn ovstorage_c_source_native_watch_windows_watched_directory_stays_deletable() -> c_int;
    fn ovstorage_c_source_native_watch_windows_renamed_directory_gives_not_found() -> c_int;
    fn ovstorage_c_source_native_watch_windows_deleted_root_held_by_deleter_gives_not_found()
    -> c_int;
    fn ovstorage_c_source_native_watch_windows_cancel_is_prompt_and_releases_handle() -> c_int;
    fn ovstorage_c_source_native_watch_windows_teardown_waits_for_cancelled_reads() -> c_int;
    fn ovstorage_c_source_native_watch_windows_deleted_during_scan_gives_not_found() -> c_int;
    fn ovstorage_c_source_native_watch_windows_replaced_root_is_rewatched() -> c_int;
    fn ovstorage_c_source_native_watch_windows_link_out_of_root_is_refused() -> c_int;
    fn ovstorage_c_source_native_watch_windows_swapped_subdirectory_is_not_followed() -> c_int;
    fn ovstorage_c_source_native_watch_windows_swapped_subdirectory_under_a_narrower_root_is_not_followed()
    -> c_int;
    fn ovstorage_c_source_native_watch_windows_swapped_subdirectory_under_a_respelled_narrower_root_is_not_followed()
    -> c_int;
    fn ovstorage_c_source_native_watch_windows_swapped_subdirectory_in_a_jail_below_the_watched_root_is_not_followed()
    -> c_int;
    fn ovstorage_c_source_native_watch_windows_root_link_out_of_root_is_refused() -> c_int;
    fn ovstorage_c_source_native_watch_windows_withheld_denial_is_retried_once() -> c_int;
    fn ovstorage_c_source_native_watch_windows_root_swapped_after_check_leaks_nothing() -> c_int;
    fn ovstorage_c_source_native_watch_windows_withheld_denial_waits_for_close() -> c_int;
    fn ovstorage_c_source_native_watch_windows_long_live_scan_leaves_an_idle_interval() -> c_int;
}

static RUNTIME_CONTRACTS: OnceLock<c_int> = OnceLock::new();
static CONTRACT_LOCK: Mutex<()> = Mutex::new(());

/// Held by the parent while one contract's child runs, so the contracts run
/// one at a time and their timing bounds hold. A contract that failed
/// released it by panicking; the next one still takes it.
fn contract_lock(_child: &mut Command) -> MutexGuard<'static, ()> {
    CONTRACT_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn ensure_runtime_contracts() {
    let status =
        *RUNTIME_CONTRACTS.get_or_init(|| unsafe { ovstorage_c_source_runtime_contracts() });
    assert_eq!(
        status, 0,
        "the process-global runtime warn/reuse contract failed"
    );
}

isolated_test! {
    /// A host-capability precondition, not backend coverage: it checks that the
    /// kernel of this runner delivers change notifications at all (inotify on
    /// Linux, ReadDirectoryChangesW on Windows), so a failure of the contract
    /// tests below can be told from a runner without them.
    fn native_change_notifications_are_available(), switch "OVSTORAGE_CC_NATIVE_WATCH_CHILD", configure contract_lock => {
        let root = temp_dir().join(format!(
            "ovstorage-native-watch-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).expect("create native watch directory");
        let directory = CString::new(root.to_str().expect("UTF-8 temp path")).unwrap();
        let created_path = root.join("created");
        let created = CString::new(created_path.to_str().expect("UTF-8 path")).unwrap();
        // SAFETY: the C helper uses the valid paths synchronously and cleans its file descriptor.
        assert_eq!(
            unsafe { ovstorage_c_source_native_watch_probe(directory.as_ptr(), created.as_ptr()) },
            0
        );
        fs::remove_dir(&root).expect("remove native watch test directory");
    }
}

/// One C contract, run alone in a child under the contract lock, after the
/// process-global runtime contract.
macro_rules! native_watch_contract {
    ($(#[$meta:meta])* $name:ident => $contract:ident) => {
        isolated_test! {
            $(#[$meta])*
            fn $name(), switch "OVSTORAGE_CC_NATIVE_WATCH_CHILD", configure contract_lock => {
                ensure_runtime_contracts();
                // SAFETY: the C contract owns its fixture, watches and
                // callback state through terminal delivery and cleans them up.
                assert_eq!(unsafe { $contract() }, 0);
            }
        }
    };
}

// Linux: inotify. Each contract opens its watches at a 60 s interval unless
// it is about polling, so a delivery within 1 s comes from the native source,
// and each asserts the group's source mode is native.
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_reports_create_modify_delete
        => ovstorage_c_source_native_watch_reports_create_modify_delete
);
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_recursive_reports_create_in_new_subdirectory
        => ovstorage_c_source_native_watch_recursive_reports_create_in_new_subdirectory
);
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_recreated_directory_is_watched
        => ovstorage_c_source_native_watch_recreated_directory_is_watched
);
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_member_ready_after_join_scan_is_served
        => ovstorage_c_source_native_watch_member_ready_after_join_scan_is_served
);
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_deleted_directory_gives_each_member_not_found
        => ovstorage_c_source_native_watch_deleted_directory_gives_each_member_not_found
);
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_cancel_is_prompt => ovstorage_c_source_native_watch_cancel_is_prompt
);
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_overflow_rescans_without_loss
        => ovstorage_c_source_native_watch_overflow_rescans_without_loss
);
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_watch_limit_falls_back_to_polling
        => ovstorage_c_source_native_watch_watch_limit_falls_back_to_polling
);
native_watch_contract!(
    #[cfg(target_os = "linux")]
    native_watch_linux_latency => ovstorage_c_source_native_watch_latency
);

// Windows: ReadDirectoryChangesW over the hub's completion port, under the
// same rules.
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_reports_create_modify_delete
        => ovstorage_c_source_native_watch_reports_create_modify_delete
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_refused_entry_matches_listing
        => ovstorage_c_source_native_watch_windows_refused_entry_matches_listing
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_recursive_reports_nested_create
        => ovstorage_c_source_native_watch_recursive_reports_create_in_new_subdirectory
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_recreated_directory_is_watched
        => ovstorage_c_source_native_watch_recreated_directory_is_watched
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_member_ready_after_join_scan_is_served
        => ovstorage_c_source_native_watch_member_ready_after_join_scan_is_served
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_deleted_directory_gives_each_member_not_found
        => ovstorage_c_source_native_watch_deleted_directory_gives_each_member_not_found
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_watched_directory_stays_deletable
        => ovstorage_c_source_native_watch_windows_watched_directory_stays_deletable
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_renamed_directory_gives_not_found
        => ovstorage_c_source_native_watch_windows_renamed_directory_gives_not_found
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_deleted_root_held_by_deleter_gives_not_found
        => ovstorage_c_source_native_watch_windows_deleted_root_held_by_deleter_gives_not_found
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_cancel_is_prompt => ovstorage_c_source_native_watch_cancel_is_prompt
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_cancel_is_prompt_and_releases_handle
        => ovstorage_c_source_native_watch_windows_cancel_is_prompt_and_releases_handle
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_teardown_waits_for_cancelled_reads
        => ovstorage_c_source_native_watch_windows_teardown_waits_for_cancelled_reads
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_root_swapped_after_check_leaks_nothing
        => ovstorage_c_source_native_watch_windows_root_swapped_after_check_leaks_nothing
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_withheld_denial_waits_for_close
        => ovstorage_c_source_native_watch_windows_withheld_denial_waits_for_close
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_withheld_denial_is_retried_once
        => ovstorage_c_source_native_watch_windows_withheld_denial_is_retried_once
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_link_out_of_root_is_refused
        => ovstorage_c_source_native_watch_windows_link_out_of_root_is_refused
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_swapped_subdirectory_is_not_followed
        => ovstorage_c_source_native_watch_windows_swapped_subdirectory_is_not_followed
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_swapped_subdirectory_under_a_narrower_root_is_not_followed
        => ovstorage_c_source_native_watch_windows_swapped_subdirectory_under_a_narrower_root_is_not_followed
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_swapped_subdirectory_under_a_respelled_narrower_root_is_not_followed
        => ovstorage_c_source_native_watch_windows_swapped_subdirectory_under_a_respelled_narrower_root_is_not_followed
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_swapped_subdirectory_in_a_jail_below_the_watched_root_is_not_followed
        => ovstorage_c_source_native_watch_windows_swapped_subdirectory_in_a_jail_below_the_watched_root_is_not_followed
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_root_link_out_of_root_is_refused
        => ovstorage_c_source_native_watch_windows_root_link_out_of_root_is_refused
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_deleted_during_scan_gives_not_found
        => ovstorage_c_source_native_watch_windows_deleted_during_scan_gives_not_found
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_replaced_root_is_rewatched
        => ovstorage_c_source_native_watch_windows_replaced_root_is_rewatched
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_overflow_rescans_without_loss
        => ovstorage_c_source_native_watch_overflow_rescans_without_loss
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_watch_failure_falls_back_to_polling
        => ovstorage_c_source_native_watch_watch_limit_falls_back_to_polling
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_latency => ovstorage_c_source_native_watch_latency
);
native_watch_contract!(
    #[cfg(windows)]
    native_watch_windows_long_live_scan_leaves_an_idle_interval
        => ovstorage_c_source_native_watch_windows_long_live_scan_leaves_an_idle_interval
);

// Both platforms: the polling fallback and the platform-neutral cadence rule.
native_watch_contract!(
    native_watch_remote_filesystem_uses_polling
        => ovstorage_c_source_native_watch_remote_filesystem_uses_polling
);
native_watch_contract!(
    native_watch_disabled_by_env_uses_polling
        => ovstorage_c_source_native_watch_disabled_by_env_uses_polling
);
native_watch_contract!(
    /// Exercised with the native source off, so polling is the only thing
    /// that can deliver.
    watch_membership_churn_keeps_polling_cadence
        => ovstorage_c_source_watch_membership_churn_keeps_polling_cadence
);
// Both platforms: a file whose directory record lags it (held open by a
// writer, or written through a hard link elsewhere) is still reported
// Modified with its new size within the group interval.
native_watch_contract!(
    watch_open_writer_growth_is_reported_polling
        => ovstorage_c_source_watch_open_writer_growth_is_reported_polling
);
native_watch_contract!(
    watch_open_writer_growth_is_reported_native
        => ovstorage_c_source_watch_open_writer_growth_is_reported_native
);
native_watch_contract!(
    watch_hard_link_write_is_reported_polling
        => ovstorage_c_source_watch_hard_link_write_is_reported_polling
);
native_watch_contract!(
    watch_hard_link_write_is_reported_native
        => ovstorage_c_source_watch_hard_link_write_is_reported_native
);
native_watch_contract!(
    native_watch_joiner_sees_no_change_from_a_lagging_record
        => ovstorage_c_source_native_watch_joiner_sees_no_change_from_a_lagging_record
);
// Both platforms: a watch keeps the jail its own address resolved under when
// a narrower root serves the directory under another spelling.
native_watch_contract!(
    watch_jail_holds_under_a_respelled_narrower_root
        => ovstorage_c_source_watch_jail_holds_under_a_respelled_narrower_root
);
