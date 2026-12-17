// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashSet, VecDeque};
use std::io::{self, BufRead, IsTerminal, Write};

use futures::StreamExt;
use ovstorage::ext::LayerExt;
use ovstorage::{
    CancellationToken, CreateDirectoryOptions, DeleteDirectoryOptions, DeleteOptions, Error,
    ErrorCode, InfoFields, ListOptions, ObjectKind, Request, Stack, Url, WatchDirectoryOptions,
    WatchDirectoryRequest,
};

use crate::commands::util::{
    OutputFormat, Step, ensure_listing_complete, ensure_trailing_slash, invalid, io_error,
    next_or_cancel, print_change_event, print_info, print_table, resolve_address,
};
use crate::session::SessionState;

pub(crate) async fn cd(
    state: &mut SessionState,
    address: &str,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    if !state.interactive {
        return Err(invalid(
            "cd has no effect outside the interactive shell — pass full URLs to other commands instead",
        ));
    }
    let stack = state.stack.clone();
    let resolved = resolve_address(address, state.pwd.as_ref())?;
    let with_slash = ensure_trailing_slash(resolved)?;
    // Probe the prefix so typos / unreachable backends fail at `cd`
    // rather than at every subsequent relative-path command. Opening the
    // stream and pulling at most one entry is the whole probe; dropping it
    // releases the listing without walking the directory.
    let mut probe = stack
        .list_stream(
            with_slash.clone(),
            ListOptions::default(),
            Some(cancel.clone()),
        )
        .await?;
    if let Some(first) = probe.next().await {
        first?;
    }
    drop(probe);
    state.pwd = Some(with_slash);
    Ok(())
}

pub(crate) async fn create_directory(
    state: &SessionState,
    address: &str,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let info = stack
        .create_directory(
            resolve_address(address, state.pwd.as_ref())?,
            CreateDirectoryOptions::default(),
            Some(cancel.clone()),
        )
        .await?;
    print_info(&info);
    Ok(())
}

pub(crate) async fn delete_directory(
    state: &SessionState,
    address: &str,
    recursive: bool,
    dry_run: bool,
    yes: bool,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let resolved = resolve_address(address, state.pwd.as_ref())?;

    if !recursive && !dry_run {
        return stack
            .delete_directory(resolved, DeleteDirectoryOptions, Some(cancel.clone()))
            .await;
    }

    let entries = enumerate_recursive(stack, &resolved, cancel).await?;

    if dry_run {
        print!("{}", format_delete_plan(&resolved, &entries));
        println!(
            "dry-run: {} entries would be deleted (no mutation)",
            entries.len()
        );
        return Ok(());
    }

    if !yes {
        if !state.interactive && !std::io::stdin().is_terminal() {
            return Err(invalid(
                "recursive delete-directory requires --yes when no interactive prompt is available; \
                 pass --dry-run first to preview the plan",
            ));
        }
        // Confirmation output must succeed before a destructive operation can be authorized.
        if !confirm_delete_plan(
            &mut io::stdout().lock(),
            &mut io::stdin().lock(),
            &resolved,
            &entries,
        )? {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "user declined recursive delete",
            ));
        }
    }

    execute_delete_plan(stack, resolved, entries, cancel).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeletePlanEntryKind {
    Object,
    Directory,
}

#[derive(Clone, Debug)]
struct DeletePlanEntry {
    address: Url,
    kind: DeletePlanEntryKind,
}

async fn enumerate_recursive(
    stack: &Stack,
    root: &Url,
    cancel: &CancellationToken,
) -> ovstorage::Result<Vec<DeletePlanEntry>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let recursive_result =
        collect_list_page(stack, root, true, true, &mut out, &mut seen, cancel).await;
    let recursive_collected = match recursive_result {
        Ok(()) => true,
        Err(err) if err.code() == ErrorCode::NotFound => return Ok(out),
        Err(err) if err.code() == ErrorCode::Unsupported => false,
        Err(err) => return Err(err),
    };

    let mut queued = VecDeque::from([root.clone()]);
    let mut scanned = HashSet::new();
    while let Some(dir) = queued.pop_front() {
        if !scanned.insert(ovstorage::address::node_key_owned(&dir)) {
            continue;
        }
        let before = out.len();
        collect_list_page(
            stack,
            &dir,
            false,
            !recursive_collected,
            &mut out,
            &mut seen,
            cancel,
        )
        .await?;
        for entry in out[before..].iter().filter(|entry| {
            entry.kind == DeletePlanEntryKind::Directory && entry.address.as_str() != root.as_str()
        }) {
            queued.push_back(entry.address.clone());
        }
    }

    Ok(out)
}

async fn collect_list_page(
    stack: &Stack,
    root: &Url,
    recursive: bool,
    include_objects: bool,
    out: &mut Vec<DeletePlanEntry>,
    seen: &mut HashSet<String>,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let mut stream = stack
        .list_stream(
            root.clone(),
            ListOptions {
                recursive,
                ..ListOptions::default()
            },
            Some(cancel.clone()),
        )
        .await?;

    {
        while let Some(item) = stream.next().await {
            let item = item?;
            if item.kind == ObjectKind::File {
                if include_objects {
                    push_delete_plan_entry(
                        out,
                        seen,
                        DeletePlanEntry {
                            address: item.address,
                            kind: DeletePlanEntryKind::Object,
                        },
                    )?;
                }
            } else {
                push_delete_plan_entry(
                    out,
                    seen,
                    DeletePlanEntry {
                        address: item.address,
                        kind: DeletePlanEntryKind::Directory,
                    },
                )?;
            }
        }
        Ok(())
    }
}

fn push_delete_plan_entry(
    out: &mut Vec<DeletePlanEntry>,
    seen: &mut HashSet<String>,
    entry: DeletePlanEntry,
) -> ovstorage::Result<()> {
    if seen.insert(ovstorage::address::node_address(&entry.address)) {
        out.push(entry);
    }
    if out.len() >= 100_000 {
        // `Internal`, not `ResourceExhausted`: this is a fixed local bound on
        // what one command may hold, so it is reached identically on every
        // attempt and a retry only pays the enumeration again. See the
        // error-code table in `docs/public/plugin-storage/CONFORMANCE.md`.
        return Err(Error::new(
            ErrorCode::Internal,
            "recursive enumeration exceeded 100,000 entries; delete in batches or use a more specific prefix",
        ));
    }
    Ok(())
}

fn sort_deepest_first(addresses: &mut [Url]) {
    addresses.sort_by(|a, b| {
        ovstorage::address::node_segment_count(b)
            .cmp(&ovstorage::address::node_segment_count(a))
            .then_with(|| b.as_str().cmp(a.as_str()))
    });
}

async fn execute_delete_plan(
    stack: &Stack,
    root: Url,
    entries: Vec<DeletePlanEntry>,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let mut objects: Vec<Url> = entries
        .iter()
        .filter(|entry| entry.kind == DeletePlanEntryKind::Object)
        .map(|entry| entry.address.clone())
        .collect();
    sort_deepest_first(&mut objects);
    for address in objects {
        if cancel.is_cancelled() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "delete cancelled mid-operation",
            ));
        }
        stack
            .delete(address, DeleteOptions::default(), Some(cancel.clone()))
            .await?;
    }

    let mut directories: Vec<Url> = entries
        .into_iter()
        .filter(|entry| entry.kind == DeletePlanEntryKind::Directory)
        .map(|entry| entry.address)
        .collect();
    sort_deepest_first(&mut directories);
    for address in directories {
        if cancel.is_cancelled() {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "delete cancelled mid-operation",
            ));
        }
        stack
            .delete_directory(address, DeleteDirectoryOptions, Some(cancel.clone()))
            .await?;
    }

    stack
        .delete_directory(root, DeleteDirectoryOptions, Some(cancel.clone()))
        .await
}

fn format_delete_plan(root: &Url, entries: &[DeletePlanEntry]) -> String {
    let mut plan = format!("Recursive delete plan for {root}:\n");
    let preview_limit = 20;
    for entry in entries.iter().take(preview_limit) {
        plan.push_str(&format!("  - {}\n", entry.address));
    }
    if entries.len() > preview_limit {
        plan.push_str(&format!("  ... ({} more)\n", entries.len() - preview_limit));
    }
    plan
}

fn confirm_delete_plan(
    output: &mut impl Write,
    input: &mut impl BufRead,
    root: &Url,
    entries: &[DeletePlanEntry],
) -> ovstorage::Result<bool> {
    write!(output, "{}", format_delete_plan(root, entries)).map_err(io_error)?;
    writeln!(output, "{} entries will be deleted.", entries.len()).map_err(io_error)?;
    write!(output, "Continue? [y/N]: ").map_err(io_error)?;
    output.flush().map_err(io_error)?;
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|err| Error::new(ErrorCode::Internal, format!("stdin read: {err}")))?;
    let answer = line.trim().to_lowercase();
    Ok(answer == "y" || answer == "yes")
}

pub(crate) async fn watch_directory(
    state: &SessionState,
    prefix: &str,
    recursive: bool,
    no_metadata_changes: bool,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    // `watch_directory` is a `Layer` primitive with no `LayerExt` verb; UFCS
    // avoids a trait-method collision with `LayerExt`'s data-plane verbs.
    let mut stream = ovstorage::Layer::watch_directory(
        state.stack.as_ref(),
        Request::new(WatchDirectoryRequest {
            prefix: resolve_address(prefix, state.pwd.as_ref())?,
            options: WatchDirectoryOptions {
                recursive,
                include_metadata_changes: !no_metadata_changes,
                ..WatchDirectoryOptions::default()
            },
        }),
        Some(cancel.clone()),
    )
    .await?;
    loop {
        match next_or_cancel(stream, cancel).await {
            Step::Event(returned, event) => {
                stream = returned;
                print_change_event(&event?)?;
            }
            Step::Done(_) => return Ok(()),
            Step::Cancelled => {
                return Err(Error::new(ErrorCode::Cancelled, "operation cancelled"));
            }
        }
    }
}

pub(crate) struct ListArgs {
    pub prefix: Option<String>,
    pub recursive: bool,
    pub full_metadata: bool,
    pub versioned_address: bool,
    pub max_results: Option<u32>,
    pub format: OutputFormat,
}

pub(crate) async fn list(
    state: &SessionState,
    args: ListArgs,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let target = match (args.prefix.as_deref(), state.pwd.as_ref()) {
        (Some(p), _) => resolve_address(p, state.pwd.as_ref())?,
        (None, Some(pwd)) => pwd.clone(),
        (None, None) => {
            return Err(invalid(
                "ls requires a prefix when not in the interactive shell",
            ));
        }
    };
    let mut stream = stack
        .list_stream(
            target,
            ListOptions {
                recursive: args.recursive,
                fields: InfoFields::from_legacy_full_metadata(args.full_metadata),
                versioned_address: args.versioned_address,
            },
            Some(cancel.clone()),
        )
        .await?;
    // The pin column appears only when the caller asked for it, so scripts
    // that parse the default output keep seeing exactly the bytes they did
    // before; a backend that volunteers a pin unasked is not shown either.
    let show_pin = args.versioned_address;
    let pin_cell = |item: &ovstorage::ObjectInfo| {
        item.versioned_address
            .as_ref()
            .map(|pin| pin.to_string())
            .unwrap_or_else(|| "-".into())
    };
    match args.format {
        OutputFormat::Human => {
            let mut emitted = 0_u32;
            while args.max_results.is_none_or(|limit| emitted < limit) {
                let Some(item) = stream.next().await else {
                    break;
                };
                let item = item?;
                if show_pin {
                    println!("{}\t{}", item.address, pin_cell(&item));
                } else {
                    println!("{}", item.address);
                }
                emitted += 1;
            }
            if args.max_results.is_some_and(|limit| emitted == limit) {
                ensure_listing_complete(&mut stream, args.max_results.unwrap()).await?;
            }
        }
        OutputFormat::Table => {
            const DEFAULT_TABLE_LIMIT: u32 = 10_000;
            let limit = args.max_results.unwrap_or(DEFAULT_TABLE_LIMIT);
            let mut items = Vec::with_capacity(limit.min(1024) as usize);
            while items.len() < limit as usize {
                let Some(item) = stream.next().await else {
                    break;
                };
                items.push(item?);
            }
            if args.max_results.is_some() && items.len() == limit as usize {
                ensure_listing_complete(&mut stream, limit).await?;
            }
            if args.max_results.is_none()
                && let Some(next) = stream.next().await
            {
                next?;
                // `Internal`, not `ResourceExhausted`: this is a fixed local bound on
                // what one command may hold, so it is reached identically on every
                // attempt and a retry only pays the enumeration again.
                return Err(Error::new(
                    ErrorCode::Internal,
                    "table output exceeds the default 10000-entry collection limit; use human output for incremental delivery or set --max-results explicitly",
                ));
            }
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    let kind = if item.kind == ObjectKind::File {
                        "object"
                    } else {
                        "subdirectory"
                    };
                    let size = item
                        .size
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".into());
                    let mut row = vec![kind.into(), size, item.address.to_string()];
                    if show_pin {
                        row.push(pin_cell(item));
                    }
                    row
                })
                .collect();
            if show_pin {
                print_table(&["KIND", "SIZE", "ADDRESS", "VERSIONED_ADDRESS"], &rows);
            } else {
                print_table(&["KIND", "SIZE", "ADDRESS"], &rows);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[tokio::test]
    async fn explicit_listing_limits_report_truncation_in_both_formats() {
        let directory = tempfile::tempdir().unwrap();
        let prefix = Url::from_directory_path(directory.path())
            .unwrap()
            .to_string();
        let config = crate::commands::init::default_stack_config();
        let stack = ovstorage::host::build_stack(&config, Vec::new())
            .await
            .unwrap();
        let state = SessionState::build(stack, config).await.unwrap();
        let cancel = CancellationToken::new();

        for count in 0..=2 {
            if count > 0 {
                std::fs::write(directory.path().join(format!("entry-{count}")), b"data").unwrap();
            }
            for format in [OutputFormat::Human, OutputFormat::Table] {
                for limit in [None, Some(0), Some(1), Some(2), Some(3)] {
                    let result = list(
                        &state,
                        ListArgs {
                            prefix: Some(prefix.clone()),
                            recursive: false,
                            full_metadata: false,
                            versioned_address: false,
                            max_results: limit,
                            format,
                        },
                        &cancel,
                    )
                    .await;
                    if limit.is_some_and(|limit| count > limit) {
                        let error = result.unwrap_err();
                        assert_eq!(error.code(), ErrorCode::Internal);
                        assert!(error.message().contains("listing truncated"));
                    } else {
                        result.unwrap();
                    }
                    assert!(!cancel.is_cancelled());
                }
            }
        }
    }

    #[test]
    fn confirmation_requires_complete_output_before_reading_an_answer() {
        let root = ovstorage::address::parse("file:///delete-me/").unwrap();
        let entries = vec![DeletePlanEntry {
            address: ovstorage::address::parse("file:///delete-me/entry").unwrap(),
            kind: DeletePlanEntryKind::Object,
        }];
        let mut output = Vec::new();
        for (answer, expected) in [("yes\n", true), ("n\n", false), ("", false)] {
            output.clear();
            assert_eq!(
                confirm_delete_plan(&mut output, &mut io::Cursor::new(answer), &root, &entries)
                    .unwrap(),
                expected
            );
        }
        assert_eq!(
            String::from_utf8(output.clone()).unwrap(),
            "Recursive delete plan for file:///delete-me/:\n  - file:///delete-me/entry\n1 entries will be deleted.\nContinue? [y/N]: "
        );

        struct FailAfter(usize);
        impl Write for FailAfter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                let written = self.0.min(bytes.len());
                self.0 -= written;
                Ok(written)
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }

        // Every write boundary and the final flush must cancel without consuming input.
        for remaining in 0..=output.len() {
            let mut input = io::Cursor::new("yes\n");
            let error = confirm_delete_plan(&mut FailAfter(remaining), &mut input, &root, &entries)
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::Cancelled);
            assert_eq!(input.position(), 0);
        }
    }

    #[test]
    fn deletion_orders_children_before_longer_parent_spellings() {
        let mut addresses = [
            ovstorage::address::parse("s3://long-reader-name@bucket/a/").unwrap(),
            ovstorage::address::parse("s3://bucket/a/b/").unwrap(),
        ];
        sort_deepest_first(&mut addresses);
        assert_eq!(addresses[0].path(), "/a/b/");
    }

    #[test]
    fn delete_plan_deduplicates_credentials_but_preserves_flat_store_keys() {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        for raw in [
            "s3://bucket/docs",
            "s3://reader@bucket/docs",
            "s3://bucket/docs/",
        ] {
            push_delete_plan_entry(
                &mut entries,
                &mut seen,
                DeletePlanEntry {
                    address: ovstorage::address::parse(raw).unwrap(),
                    kind: DeletePlanEntryKind::Object,
                },
            )
            .unwrap();
        }
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].address.path(), "/docs");
        assert_eq!(entries[1].address.path(), "/docs/");
    }
}
