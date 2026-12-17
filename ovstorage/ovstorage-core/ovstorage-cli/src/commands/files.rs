// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use ovstorage::ext::LayerExt;
use ovstorage::{
    Body, CancellationToken, CheckAccessRequest, CopyOptions, DeleteOptions, Error, ErrorCode,
    IfDestExists, InfoFields, ListVersionsOptions, ListVersionsRequest, ReadOptions, ReadRequest,
    RenameOptions, Request, StatOptions, UpdateMetadataOptions, WriteOptions,
};

use crate::commands::util::{
    OutputFormat, ensure_listing_complete, parse_if_dest_opt, parse_if_match_opt, parse_key_value,
    parse_ops, parse_range, print_info, print_info_json, print_table, resolve_address,
    stdin_body_stream, stream_read_to_path, stream_read_to_writer,
};
use crate::session::SessionState;

pub(crate) async fn stat(
    state: &SessionState,
    address: &str,
    full_metadata: bool,
    versioned_address: bool,
    json: bool,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let info = stack
        .stat(
            resolve_address(address, state.pwd.as_ref())?,
            StatOptions {
                fields: InfoFields::from_legacy_full_metadata(full_metadata),
                versioned_address,
            },
            Some(cancel.clone()),
        )
        .await?;
    if json {
        print_info_json(&info);
    } else {
        print_info(&info);
    }
    Ok(())
}

pub(crate) async fn read(
    state: &SessionState,
    address: &str,
    output: Option<&str>,
    range: Option<&str>,
    if_match: Option<&str>,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let range = range.map(parse_range).transpose()?;
    let if_match = parse_if_match_opt(if_match)?;
    let addr = resolve_address(address, state.pwd.as_ref())?;
    let opts = ReadOptions {
        range,
        if_match,
        max_bytes: None,
    };
    match output {
        None | Some("-") => {
            stream_read_to_writer(stack, addr, opts, &mut crate::output::stdout(), cancel).await
        }
        Some(path) => stream_read_to_path(stack, addr, opts, Path::new(path), cancel).await,
    }
}

pub(crate) struct WriteArgs {
    pub address: String,
    pub input: Option<String>,
    pub no_overwrite: bool,
    pub if_match: Option<String>,
    pub metadata: Vec<String>,
    pub message: Option<String>,
}

pub(crate) async fn write(
    state: &SessionState,
    args: WriteArgs,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let body = match args.input.as_deref() {
        None | Some("-") => Body::Stream(stdin_body_stream()),
        Some(path) => Body::LocalFile(PathBuf::from(path)),
    };
    let if_match = parse_if_match_opt(args.if_match.as_deref())?;
    if if_match.is_some() && args.no_overwrite {
        return Err(ovstorage::Error::new(
            ovstorage::ErrorCode::InvalidArgument,
            "--if-match and --no-overwrite are mutually exclusive",
        ));
    }
    let user_metadata = if args.metadata.is_empty() {
        None
    } else {
        let mut map = ovstorage::UserMetadata::new();
        for entry in args.metadata {
            let (key, value) = parse_key_value(&entry)?;
            map.insert(key, value);
        }
        Some(map)
    };
    let result = stack
        .write(
            resolve_address(&args.address, state.pwd.as_ref())?,
            body,
            WriteOptions {
                if_dest: match (if_match, args.no_overwrite) {
                    (Some(etag), _) => IfDestExists::MatchEtag(etag),
                    (None, true) => IfDestExists::Fail,
                    (None, false) => IfDestExists::Overwrite,
                },
                size_hint: None,
                user_metadata,
                message: args.message,
            },
            Some(cancel.clone()),
        )
        .await?;
    print_info(&result.info);
    Ok(())
}

pub(crate) async fn delete(
    state: &SessionState,
    address: &str,
    if_match: Option<&str>,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let if_match = parse_if_match_opt(if_match)?;
    stack
        .delete(
            resolve_address(address, state.pwd.as_ref())?,
            DeleteOptions { if_match },
            Some(cancel.clone()),
        )
        .await
}

pub(crate) struct UpdateMetadataArgs {
    pub address: String,
    pub set: Vec<String>,
    pub remove: Vec<String>,
    pub if_match: Option<String>,
    pub allow_rewrite_emulation: bool,
    pub message: Option<String>,
}

pub(crate) async fn update_metadata(
    state: &SessionState,
    args: UpdateMetadataArgs,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let mut options = UpdateMetadataOptions::default();
    for entry in args.set {
        let (key, value) = parse_key_value(&entry)?;
        options.user_metadata_set.insert(key, value);
    }
    options.user_metadata_remove = args.remove;
    options.if_match = parse_if_match_opt(args.if_match.as_deref())?;
    options.allow_rewrite_emulation = args.allow_rewrite_emulation;
    options.message = args.message;
    let stack = &state.stack;
    let info = stack
        .update_metadata(
            resolve_address(&args.address, state.pwd.as_ref())?,
            options,
            Some(cancel.clone()),
        )
        .await?;
    print_info(&info);
    Ok(())
}

pub(crate) async fn check_access(
    state: &SessionState,
    address: &str,
    ops: &str,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    // `check_access` is a `Layer` primitive with no ergonomic `LayerExt` verb;
    // call it by UFCS so importing `Layer` doesn't collide with `LayerExt`'s
    // same-named data-plane verbs.
    let decision = ovstorage::Layer::check_access(
        state.stack.as_ref(),
        Request::new(CheckAccessRequest {
            address: resolve_address(address, state.pwd.as_ref())?,
            operations: parse_ops(ops)?,
        }),
        Some(cancel.clone()),
    )
    .await?;
    println!("allowed={}", decision.allowed);
    if let Some(reason) = decision.reason {
        println!("reason={reason}");
    }
    Ok(())
}

pub(crate) async fn cp(
    state: &SessionState,
    src: &str,
    dest: &str,
    if_source: Option<&str>,
    if_dest: Option<&str>,
    message: Option<String>,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let if_source = parse_if_match_opt(if_source)?;
    let if_dest = parse_if_dest_opt(if_dest)?;
    let result = stack
        .copy(
            resolve_address(src, state.pwd.as_ref())?,
            resolve_address(dest, state.pwd.as_ref())?,
            CopyOptions {
                if_source,
                if_dest,
                message,
            },
            Some(cancel.clone()),
        )
        .await?;
    print_info(&result.info);
    Ok(())
}

pub(crate) async fn mv(
    state: &SessionState,
    src: &str,
    dest: &str,
    if_source: Option<&str>,
    if_dest: Option<&str>,
    message: Option<String>,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    let stack = &state.stack;
    let if_source = parse_if_match_opt(if_source)?;
    let if_dest = parse_if_dest_opt(if_dest)?;
    stack
        .rename(
            resolve_address(src, state.pwd.as_ref())?,
            resolve_address(dest, state.pwd.as_ref())?,
            RenameOptions {
                if_source,
                if_dest,
                message,
            },
            Some(cancel.clone()),
        )
        .await
}

pub(crate) async fn list_versions(
    state: &SessionState,
    address: &str,
    max_results: Option<u32>,
    format: OutputFormat,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    use futures::StreamExt as _;

    // `Layer` primitive (no `LayerExt` verb): UFCS avoids a trait-method
    // collision with `LayerExt` (see `check_access`).
    let mut stream = ovstorage::Layer::list_versions(
        state.stack.as_ref(),
        Request::new(ListVersionsRequest {
            address: resolve_address(address, state.pwd.as_ref())?,
            options: ListVersionsOptions::default(),
        }),
        Some(cancel.clone()),
    )
    .await?;
    match format {
        OutputFormat::Human => {
            let mut emitted = 0_u32;
            while max_results.is_none_or(|limit| emitted < limit) {
                let Some(item) = stream.next().await else {
                    break;
                };
                println!("{}", item?.address);
                emitted += 1;
            }
            if max_results.is_some_and(|limit| emitted == limit) {
                ensure_listing_complete(&mut stream, max_results.unwrap()).await?;
            }
        }
        OutputFormat::Table => {
            // Aligned output must collect before rendering, so it takes the
            // same explicit bound as `list --format table`.
            const DEFAULT_TABLE_LIMIT: u32 = 10_000;
            let limit = max_results.unwrap_or(DEFAULT_TABLE_LIMIT);
            let mut items = Vec::with_capacity(limit.min(1024) as usize);
            while items.len() < limit as usize {
                let Some(item) = stream.next().await else {
                    break;
                };
                items.push(item?);
            }
            if max_results.is_some() && items.len() == limit as usize {
                ensure_listing_complete(&mut stream, limit).await?;
            }
            if max_results.is_none()
                && let Some(next) = stream.next().await
            {
                next?;
                // `Internal`, not `ResourceExhausted`: fixed local bound, reached
                // identically on every retry.
                return Err(Error::new(
                    ErrorCode::Internal,
                    "table output exceeds the default 10000-entry collection limit; use human output for incremental delivery or set --max-results explicitly",
                ));
            }
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|item| {
                    let size = item
                        .size
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".into());
                    vec![size, item.address.to_string()]
                })
                .collect();
            print_table(&["SIZE", "ADDRESS"], &rows);
        }
    }
    Ok(())
}

pub(crate) async fn get_latest_version(
    state: &SessionState,
    address: &str,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    // `Layer` primitive (no `LayerExt` verb): UFCS avoids a trait-method
    // collision with `LayerExt` (see `check_access`).
    let item = ovstorage::Layer::get_latest_version(
        state.stack.as_ref(),
        Request::new(ReadRequest {
            address: resolve_address(address, state.pwd.as_ref())?,
            options: ReadOptions::default(),
        }),
        Some(cancel.clone()),
    )
    .await?;
    print_info(&item);
    Ok(())
}
