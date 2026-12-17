// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

#[macro_use]
mod output;
mod commands;
mod interrupt;
mod session;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use ovstorage::{CancellationToken, Error, ErrorCode};

use crate::commands::util::OutputFormat;
use crate::interrupt::{InterruptDecision, interrupt_decision};

#[derive(Parser)]
#[command(
    name = "ovstorage",
    version,
    about = "Command-line tool for ovstorage."
)]
pub(crate) struct Cli {
    /// Load configuration from PATH (overrides $OVSTORAGE_CONFIG and the default search path).
    #[arg(long, value_name = "PATH", global = true, conflicts_with = "no_config")]
    config: Option<PathBuf>,
    /// Skip startup config loading entirely.
    #[arg(long, global = true)]
    no_config: bool,
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// List configured routes.
    #[command(aliases = ["routes", "list-roots", "roots"])]
    ListRoutes,
    /// List backend kinds declared by the active Stack.
    #[command(aliases = ["backends", "kinds"])]
    ListBackends,
    /// List registered connections, including ones that publish no route.
    /// The id in the first column is the selector other connection commands take.
    #[command(aliases = ["connections"])]
    ListConnections,
    /// Aggregate Stack diagnostic state into a single report.
    Doctor {
        /// Emit the report as a versioned JSON envelope on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Print metadata for an object.
    #[command(alias = "info")]
    Stat {
        address: String,
        /// Emit metadata as a JSON object.
        #[arg(long)]
        json: bool,
        /// Request size, modification time, etag, permissions and last writer.
        #[arg(long)]
        full_metadata: bool,
        /// Ask the backend for the address that names this version of the object, paying for the lookup where it is not free.
        #[arg(long)]
        versioned_address: bool,
    },
    /// Read an object's contents.
    #[command(aliases = ["cat", "get"])]
    Read {
        address: String,
        /// Write output to FILE instead of stdout.
        #[arg(short = 'o', value_name = "FILE")]
        output: Option<String>,
        /// Byte range as START-END (inclusive) or START- for open-ended.
        #[arg(long, value_name = "RANGE")]
        range: Option<String>,
        /// Etag precondition: refuse the read unless the target's
        /// current etag matches. Opaque token from a prior `stat` /
        /// read; mismatch surfaces as `PreconditionFailed`.
        #[arg(long, value_name = "ETAG")]
        if_match: Option<String>,
    },
    /// Write an object.
    #[command(alias = "put")]
    Write {
        address: String,
        /// Read body from FILE instead of stdin.
        #[arg(short = 'i', value_name = "FILE")]
        input: Option<String>,
        /// Fail if the destination already exists.
        #[arg(long)]
        no_overwrite: bool,
        /// Destination etag precondition: refuse the write unless the
        /// destination's current etag matches (see `read --if-match`).
        /// Mutually exclusive with `--no-overwrite`.
        #[arg(long, value_name = "ETAG")]
        if_match: Option<String>,
        /// Repeatable: KEY=VALUE user-metadata pairs sent with the write.
        #[arg(long, value_name = "KEY=VALUE")]
        metadata: Vec<String>,
        /// Annotation attached to this operation (e.g. checkpoint commit
        /// message on backends that version objects). Backends without
        /// per-operation annotation drop it silently.
        #[arg(long, short = 'm', value_name = "MSG")]
        message: Option<String>,
    },
    /// Delete an object.
    #[command(aliases = ["rm", "remove", "del"])]
    Delete {
        address: String,
        /// Etag precondition (see `read --if-match`).
        #[arg(long, value_name = "ETAG")]
        if_match: Option<String>,
    },
    /// List objects under a prefix, or the current directory when no prefix is given.
    #[command(aliases = ["ls", "ll", "dir"])]
    List {
        prefix: Option<String>,
        #[arg(long)]
        recursive: bool,
        /// Request size, modification time, etag, permissions and last writer.
        #[arg(long)]
        full_metadata: bool,
        /// Ask the backend for the address that names this version of the object, paying for the lookup where it is not free.
        #[arg(long)]
        versioned_address: bool,
        /// Stop after this many streamed entries. Table output otherwise has a 10,000-entry collection limit.
        #[arg(long)]
        max_results: Option<u32>,
        /// Output format: 'human' (one address per line) or 'table' (aligned columns).
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
    },
    /// Copy an object. Copy carries two precondition operands; reach
    /// them with `--if-source` (source-side etag) and `--if-dest`
    /// (destination-side).
    #[command(alias = "copy")]
    Cp {
        src: String,
        dest: String,
        /// Source-side etag precondition: refuse the copy unless the
        /// source's current etag matches. Opaque token from a prior
        /// `stat` / read.
        #[arg(long, value_name = "ETAG", alias = "if-match")]
        if_source: Option<String>,
        /// Destination-side precondition. One of: `overwrite`
        /// (default, clobber unconditionally), `fail` (refuse if the
        /// destination exists), `match:<etag>` (overwrite only when
        /// the destination's current etag matches).
        #[arg(long, value_name = "SPEC")]
        if_dest: Option<String>,
        /// Annotation attached to this operation (see `write --message`).
        #[arg(long, short = 'm', value_name = "MSG")]
        message: Option<String>,
    },
    /// List versions of an object.
    #[command(alias = "versions")]
    ListVersions {
        address: String,
        /// Stop after this many streamed versions. Table output otherwise has a 10,000-entry collection limit.
        #[arg(long)]
        max_results: Option<u32>,
        /// Output format: 'human' (one address per line) or 'table' (aligned columns).
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
    },
    /// Resolve an address to a single pinned version: returns the
    /// addressed version when the URL carries the backend's
    /// version-modifier query, else the current head.
    #[command(alias = "pin-latest")]
    GetLatestVersion { address: String },
    /// Move/rename an object. Rename carries two precondition
    /// operands; reach them with `--if-source` (source-side etag) and
    /// `--if-dest` (destination-side).
    #[command(aliases = ["move", "rename", "ren"])]
    Mv {
        src: String,
        dest: String,
        /// Source-side etag precondition: refuse the move unless the
        /// source's current etag matches.
        #[arg(long, value_name = "ETAG", alias = "if-match")]
        if_source: Option<String>,
        /// Destination-side precondition. One of: `overwrite`
        /// (default), `fail`, or `match:<etag>` (see `cp --if-dest`).
        #[arg(long, value_name = "SPEC")]
        if_dest: Option<String>,
        /// Annotation attached to this operation (see `write --message`).
        #[arg(long, short = 'm', value_name = "MSG")]
        message: Option<String>,
    },
    /// Create a directory.
    #[command(aliases = ["mkdir", "make-dir", "md"])]
    CreateDirectory { address: String },
    /// Remove a directory. Without `--recursive`, fails if the directory
    /// is not empty. With `--recursive`, prompts for confirmation listing
    /// the entries that would be deleted, unless `--yes` is passed.
    /// `--dry-run` enumerates the entries without mutating.
    #[command(aliases = ["rmdir", "remove-dir", "rd"])]
    DeleteDirectory {
        address: String,
        /// Remove the directory and all its descendants.
        #[arg(long)]
        recursive: bool,
        /// Enumerate the entries that would be deleted and exit without mutating.
        #[arg(long)]
        dry_run: bool,
        /// Skip the confirmation prompt.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Update user metadata on an object.
    #[command(alias = "set-meta")]
    UpdateMetadata {
        address: String,
        /// Repeatable: KEY=VALUE pairs to set.
        #[arg(long, value_name = "KEY=VALUE")]
        set: Vec<String>,
        /// Repeatable: keys to remove.
        #[arg(long, value_name = "KEY")]
        remove: Vec<String>,
        /// Etag precondition (see `read --if-match`).
        #[arg(long, value_name = "ETAG")]
        if_match: Option<String>,
        /// Allow the backend to emulate metadata updates by rewriting the object.
        #[arg(long)]
        allow_rewrite_emulation: bool,
        /// Annotation attached to this operation (see `write --message`).
        #[arg(long, short = 'm', value_name = "MSG")]
        message: Option<String>,
    },
    /// Check whether the principal can perform OPS on ADDRESS.
    /// OPS is a comma-separated list of: read, write, delete, update_metadata.
    #[command(alias = "access")]
    CheckAccess { address: String, ops: String },
    /// Set the current directory for resolving relative paths in subsequent
    /// commands. Only meaningful inside the interactive shell — outside of it,
    /// the new directory is discarded as the process exits.
    #[command(alias = "chdir")]
    Cd { address: String },
    /// Print arguments to stdout. Useful for marking sections in scripted
    /// REPL sessions (`ovstorage <<EOF ... EOF`).
    Echo {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        words: Vec<String>,
    },
    /// Interactively configure a backend connection.
    /// Walks the chosen plugin's config + credential schema and verifies the result.
    /// Supplying KIND alone (or no args) runs the wizard; supplying KIND plus
    /// values for every required config field skips the wizard end-to-end
    /// (secrets for the chosen auth method are still prompted at the TTY).
    Connect {
        /// Backend kind id (e.g. `nucleus`, `gcs`, `file`). Omit to pick interactively.
        kind: Option<String>,
        /// Values for the kind's required config fields, in schema declaration order.
        /// Either supply none (run the wizard) or supply all of them (skip the wizard).
        fields: Vec<String>,
        /// Credential method id. Defaults to the kind's first method when the
        /// backend advertises any. Ignored for backends with no credential methods.
        #[arg(long, value_name = "ID")]
        auth: Option<String>,
        /// Display name for the connection. Skipped (left empty) when omitted in
        /// non-interactive mode; prompted by the wizard otherwise.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Layer instance to attach the connection to (`[ovstorage.layers.<name>]`).
        /// Required only when the graph has more than one backend layer of the
        /// chosen kind, where the kind alone does not name one — the two-tenant
        /// arrangement. `list-backends` and `list-routes` show what the active
        /// Stack declares.
        #[arg(long, value_name = "LAYER")]
        target: Option<String>,
        /// Surface every config field and walk every credential field individually,
        /// instead of asking only for common fields and picking a credential method.
        /// Wizard-only; cannot be combined with positional field values.
        #[arg(long)]
        advanced: bool,
    },
    /// Drive interactive authentication for an existing connection. Use
    /// when a refresh token expired (the connection sits in `AwaitingAuth`
    /// after startup) or when the user wants to log in again without
    /// rebuilding the connection's config. Surfaces the same
    /// `OpenBrowser` / `DeviceCode` events as `connect`.
    Reauth {
        /// Connection display name (matched against `Stack::list_connections`).
        name: String,
    },
    /// Remove a registered connection, freeing the route prefix it held.
    /// Works for a connection that publishes no route — one parked in
    /// `AwaitingAuth`, or refused into `AuthFailed` — which is the case
    /// `list-routes` cannot show and an operator most often needs to clear.
    /// Removal does not guarantee that the durable credential was deleted:
    /// deletion may be skipped when another live connection shares its stable
    /// id, or a durable delete failure is recorded without failing removal.
    /// Successful deletion does not revoke tokens already issued: they remain
    /// valid at the identity provider until they expire, and other processes
    /// on this machine may keep serving until their access tokens expire or the
    /// server rejects them. Use the provider's revocation or account tools to
    /// invalidate credentials there.
    /// When deletion runs and succeeds, the stored credential is gone from
    /// this machine.
    Disconnect {
        /// Connection id (the first column of `list-connections`) or display
        /// name. The id wins when a display name is spelled like one.
        selector: String,
    },
    /// Create and load a minimal file-backed stack configuration.
    Init {
        /// Output path. Defaults to ./ovstorage.toml.
        #[arg(default_value = "ovstorage.toml")]
        path: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Serialize the active configuration (loaded + this session's pending
    /// connections) to a TOML file.
    WriteConfig {
        /// Output path. Defaults to ./ovstorage.toml.
        #[arg(default_value = "ovstorage.toml")]
        path: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
        /// How plaintext secrets typed at `connect` are encoded in the TOML.
        /// Required when there are plaintext credentials to encode; ignored
        /// otherwise. `${ENV_VAR}` refs you chose at connect and refs from the
        /// loaded config pass through unchanged regardless.
        #[arg(long, value_enum)]
        secrets: Option<commands::write_config::SecretsPolicy>,
    },
    /// Watch a directory for changes; emits one JSON event per line.
    WatchDirectory {
        prefix: String,
        #[arg(long)]
        recursive: bool,
        /// Skip metadata-only changes.
        #[arg(long)]
        no_metadata_changes: bool,
    },
}

// Multi-threaded runtime so background tasks (e.g. the address-roots
// watcher) keep getting polled while the REPL blocks the foreground
// thread on synchronous `inquire` prompts.
#[tokio::main]
async fn main() {
    install_panic_hook();
    let _tracing = match init_tracing_if_requested() {
        Ok(guard) => guard,
        Err(error) if error.code() == ErrorCode::AlreadyExists => ovstorage::TracingGuard::noop(),
        Err(error) => {
            eprintln!("{}: {}", error_code_name(error.code()), error.message());
            std::process::exit(exit_code(error.code()));
        }
    };
    if let Err(error) = run().await {
        eprintln!("{}: {}", error_code_name(error.code()), error.message());
        std::process::exit(exit_code(error.code()));
    }
}

fn init_tracing_if_requested() -> ovstorage::Result<ovstorage::TracingGuard> {
    if tracing_requested_from_env() {
        ovstorage::init_tracing_from_env()
    } else {
        Ok(ovstorage::TracingGuard::noop())
    }
}

fn tracing_requested_from_env() -> bool {
    tracing_requested_from_env_with(|name| std::env::var_os(name))
}

fn tracing_requested_from_env_with(mut var: impl FnMut(&str) -> Option<OsString>) -> bool {
    if env_value_is_nonempty(var("OVSTORAGE_LOG").as_deref())
        || env_value_is_nonempty(var("RUST_LOG").as_deref())
    {
        return true;
    }

    let ovstorage_otlp = var("OVSTORAGE_OTLP");
    if env_value_is_true(var("OTEL_SDK_DISABLED").as_deref())
        || env_value_is_false(ovstorage_otlp.as_deref())
    {
        return false;
    }

    env_value_is_true(ovstorage_otlp.as_deref())
        || env_value_is_nonempty(var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").as_deref())
        || env_value_is_nonempty(var("OTEL_EXPORTER_OTLP_ENDPOINT").as_deref())
}

fn env_value_is_nonempty(value: Option<&OsStr>) -> bool {
    value.is_some_and(|value| !value.is_empty())
}

fn env_value_is_true(value: Option<&OsStr>) -> bool {
    env_value_matches_bool(value, &["1", "true", "yes", "on"])
}

fn env_value_is_false(value: Option<&OsStr>) -> bool {
    env_value_matches_bool(value, &["0", "false", "no", "off"])
}

fn env_value_matches_bool(value: Option<&OsStr>, matches: &[&str]) -> bool {
    value
        .and_then(OsStr::to_str)
        .map(|value| {
            let value = value.to_ascii_lowercase();
            matches.iter().any(|candidate| value == *candidate)
        })
        .unwrap_or(false)
}

/// Install a panic hook that prints the panic to stderr and exits 99
/// (the documented "internal panic" code in `cli.md`). Without this,
/// panics use Rust's default hook and exit with status 101, which
/// operator scripts cannot distinguish from the spec-named exit codes.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|loc| format!(" at {}:{}", loc.file(), loc.line()))
            .unwrap_or_default();
        let message = info
            .payload()
            .downcast_ref::<&'static str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<unknown panic payload>");
        eprintln!("panic{location}: {message}");
        std::process::exit(99);
    }));
}

async fn run() -> ovstorage::Result<()> {
    let cli = Cli::parse();

    let loaded = load_startup_config(cli.no_config, cli.config.as_deref())?;
    // Startup composes the configured connections, and applying one waits for
    // the route-table catch-up that makes it routable. A backend that never
    // answers holds that wait for the library's 30-second bound, which is a very
    // long time to stare at a CLI that has printed nothing. Ctrl+C owns the same
    // exit here as it does mid-command.
    let startup_cancel = CancellationToken::new();
    // One double-tap window spanning startup AND dispatch: a press during the
    // build and a second while the command runs are the same gesture to the
    // user, and the second must force-exit.
    let mut interrupt_at: Option<std::time::Instant> = None;
    let stack = with_interrupt(
        build_stack(&loaded, Some(startup_cancel.clone())),
        &startup_cancel,
        &mut interrupt_at,
    )
    .await?;
    // Honour the press even if the build finished anyway. Nothing on the build
    // path is obliged to turn a fired token into an error -- `build_with_cancel`
    // has no cancellation checkpoint of its own, and the built-in factories
    // ignore the token entirely -- so a build that completes before any layer
    // observes it would otherwise fall through and run the very command the
    // user just tried to abort.
    if startup_cancel.is_cancelled() {
        return Err(Error::new(
            ErrorCode::Cancelled,
            "startup was interrupted before the command ran",
        ));
    }
    let mut state = session::SessionState::build(stack, loaded).await?;

    let Some(command) = cli.command else {
        return commands::repl::run(&mut state).await;
    };

    dispatch_with_cancel(command, &mut state, &mut interrupt_at).await
}

/// Resolve the startup config according to flag precedence:
/// `--no-config` → empty, else `--config PATH` → parse, else `$OVSTORAGE_CONFIG`
/// → parse, else the default search path. None present is fine; the CLI runs
/// with no pre-configured connections.
fn load_startup_config(
    no_config: bool,
    explicit: Option<&Path>,
) -> ovstorage::Result<ovstorage::StackConfig> {
    if no_config {
        return Ok(ovstorage::StackConfig::default());
    }
    if let Some(path) = explicit {
        return ovstorage::StackConfig::from_toml_path(path);
    }
    if let Some(path) = std::env::var_os("OVSTORAGE_CONFIG") {
        return ovstorage::StackConfig::from_toml_path(Path::new(&path));
    }
    Ok(ovstorage::StackConfig::from_default_path()?.unwrap_or_default())
}

/// Inner command dispatch; for end-user paths, use `dispatch_with_cancel`.
pub(crate) async fn dispatch(
    command: Command,
    state: &mut session::SessionState,
    cancel: &CancellationToken,
) -> ovstorage::Result<()> {
    match command {
        Command::ListRoutes => commands::connect::list_routes(state, cancel).await?,
        Command::ListBackends => commands::connect::list_backends(state)?,
        Command::ListConnections => commands::connections::list(state, cancel).await?,
        Command::Doctor { json } => commands::doctor::run(state.stack.clone(), json).await?,
        Command::Stat {
            address,
            full_metadata,
            versioned_address,
            json,
        } => {
            commands::files::stat(
                state,
                &address,
                full_metadata,
                versioned_address,
                json,
                cancel,
            )
            .await?
        }
        Command::Read {
            address,
            output,
            range,
            if_match,
        } => {
            commands::files::read(
                state,
                &address,
                output.as_deref(),
                range.as_deref(),
                if_match.as_deref(),
                cancel,
            )
            .await?
        }
        Command::Write {
            address,
            input,
            no_overwrite,
            if_match,
            metadata,
            message,
        } => {
            commands::files::write(
                state,
                commands::files::WriteArgs {
                    address,
                    input,
                    no_overwrite,
                    if_match,
                    metadata,
                    message,
                },
                cancel,
            )
            .await?
        }
        Command::Delete { address, if_match } => {
            commands::files::delete(state, &address, if_match.as_deref(), cancel).await?
        }
        Command::List {
            prefix,
            recursive,
            full_metadata,
            versioned_address,
            max_results,
            format,
        } => {
            commands::directory::list(
                state,
                commands::directory::ListArgs {
                    prefix,
                    recursive,
                    full_metadata,
                    versioned_address,
                    max_results,
                    format,
                },
                cancel,
            )
            .await?
        }
        Command::Cp {
            src,
            dest,
            if_source,
            if_dest,
            message,
        } => {
            commands::files::cp(
                state,
                &src,
                &dest,
                if_source.as_deref(),
                if_dest.as_deref(),
                message,
                cancel,
            )
            .await?
        }
        Command::ListVersions {
            address,
            max_results,
            format,
        } => commands::files::list_versions(state, &address, max_results, format, cancel).await?,
        Command::GetLatestVersion { address } => {
            commands::files::get_latest_version(state, &address, cancel).await?
        }
        Command::Mv {
            src,
            dest,
            if_source,
            if_dest,
            message,
        } => {
            commands::files::mv(
                state,
                &src,
                &dest,
                if_source.as_deref(),
                if_dest.as_deref(),
                message,
                cancel,
            )
            .await?
        }
        Command::CreateDirectory { address } => {
            commands::directory::create_directory(state, &address, cancel).await?
        }
        Command::DeleteDirectory {
            address,
            recursive,
            dry_run,
            yes,
        } => {
            commands::directory::delete_directory(state, &address, recursive, dry_run, yes, cancel)
                .await?
        }
        Command::UpdateMetadata {
            address,
            set,
            remove,
            if_match,
            allow_rewrite_emulation,
            message,
        } => {
            commands::files::update_metadata(
                state,
                commands::files::UpdateMetadataArgs {
                    address,
                    set,
                    remove,
                    if_match,
                    allow_rewrite_emulation,
                    message,
                },
                cancel,
            )
            .await?
        }
        Command::CheckAccess { address, ops } => {
            commands::files::check_access(state, &address, &ops, cancel).await?
        }
        Command::Cd { address } => commands::directory::cd(state, &address, cancel).await?,
        Command::Echo { words } => println!("{}", words.join(" ")),
        Command::Connect {
            kind,
            fields,
            auth,
            name,
            target,
            advanced,
        } => {
            commands::connect::run(
                state,
                commands::connect::Args {
                    kind,
                    fields,
                    auth,
                    name,
                    target,
                    advanced,
                },
                cancel,
            )
            .await?
        }
        Command::Reauth { name } => commands::connect::reauth(state, &name, cancel).await?,
        Command::Disconnect { selector } => {
            commands::connections::disconnect(state, &selector, cancel).await?
        }
        Command::Init { path, force } => commands::init::run(state, &path, force, cancel).await?,
        Command::WriteConfig {
            path,
            force,
            secrets,
        } => commands::write_config::run(state, &path, force, secrets)?,
        Command::WatchDirectory {
            prefix,
            recursive,
            no_metadata_changes,
        } => {
            commands::directory::watch_directory(
                state,
                &prefix,
                recursive,
                no_metadata_changes,
                cancel,
            )
            .await?
        }
    }
    Ok(())
}

/// Run `dispatch` with SIGINT handling: first Ctrl+C cancels the
/// in-flight command cooperatively; a second Ctrl+C within
/// `interrupt::INTERRUPT_WINDOW` force-exits with code 130.
pub(crate) async fn dispatch_with_cancel(
    command: Command,
    state: &mut session::SessionState,
    previous: &mut Option<std::time::Instant>,
) -> ovstorage::Result<()> {
    let token = CancellationToken::new();
    with_interrupt(dispatch(command, state, &token), &token, previous).await
}

/// Drive `operation` under the Ctrl+C double-tap state machine: the first press
/// cancels `token` cooperatively and lets the operation report its own outcome;
/// a second press within `interrupt::INTERRUPT_WINDOW` force-exits with code
/// 130. Shared by startup composition and command dispatch so both answer
/// Ctrl+C the same way.
async fn with_interrupt<T>(
    operation: impl std::future::Future<Output = T>,
    token: &CancellationToken,
    previous: &mut Option<std::time::Instant>,
) -> T {
    let mut operation = std::pin::pin!(operation);
    loop {
        tokio::select! {
            res = &mut operation => return res,
            _ = tokio::signal::ctrl_c() => {
                let now = std::time::Instant::now();
                match interrupt_decision(*previous, now) {
                    InterruptDecision::Escalate => std::process::exit(130),
                    InterruptDecision::Arm => {
                        eprintln!(
                            "^C — press Ctrl+C again within {}s to force-exit",
                            crate::interrupt::INTERRUPT_WINDOW.as_secs(),
                        );
                        token.cancel();
                        *previous = Some(now);
                    }
                }
            }
        }
    }
}

async fn build_stack(
    config: &ovstorage::StackConfig,
    cancel: Option<ovstorage::CancellationToken>,
) -> ovstorage::Result<Arc<ovstorage::Stack>> {
    let factories = load_runtime_factories()?;
    ovstorage::host::build_stack_with_cancel(config, factories, cancel).await
}

pub(crate) fn load_runtime_factories() -> ovstorage::Result<Vec<ovstorage::LoadedLayerFactory>> {
    ovstorage::init_auth_substrate(Some(&cli_auth_state_root()?))?;

    // SAFETY: dlopen runs platform loader hooks; the user/operator controls
    // `OVSTORAGE_PLUGIN_DIR` and the binary's install dir.
    let factories = match ovstorage::default_plugin_dir() {
        Some(dir) => unsafe { ovstorage::load_layer_plugins_from_dir(&dir, false)? },
        None => Vec::new(),
    };
    Ok(factories)
}

fn cli_auth_state_root() -> ovstorage::Result<PathBuf> {
    ovstorage::auth::default_state_root()
}

pub(crate) fn error_code_name(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::NotFound => "NotFound",
        ErrorCode::AlreadyExists => "AlreadyExists",
        ErrorCode::PermissionDenied => "PermissionDenied",
        ErrorCode::PreconditionFailed => "PreconditionFailed",
        ErrorCode::Conflict => "Conflict",
        ErrorCode::DirectoryNotEmpty => "DirectoryNotEmpty",
        ErrorCode::Unsupported => "Unsupported",
        ErrorCode::InvalidArgument => "InvalidArgument",
        ErrorCode::IncompatibleType => "IncompatibleType",
        ErrorCode::Locked => "Locked",
        ErrorCode::Cancelled => "Cancelled",
        ErrorCode::DeadlineExceeded => "DeadlineExceeded",
        ErrorCode::Transient => "Transient",
        ErrorCode::ResourceExhausted => "ResourceExhausted",
        ErrorCode::IntegrityFailure => "IntegrityFailure",
        ErrorCode::BrokerUnavailable => "BrokerUnavailable",
        ErrorCode::AuthRequired => "AuthRequired",
        ErrorCode::AuthCancelled => "AuthCancelled",
        ErrorCode::AuthExpired => "AuthExpired",
        ErrorCode::ObjectModified => "ObjectModified",
        ErrorCode::NoRoute => "NoRoute",
        ErrorCode::NotConfigured => "NotConfigured",
        ErrorCode::CredentialUnavailable => "CredentialUnavailable",
        ErrorCode::CredentialExpired => "CredentialExpired",
        ErrorCode::PartialCompletion => "PartialCompletion",
        ErrorCode::ReadCapExceeded => "ReadCapExceeded",
        ErrorCode::CommitAmbiguous => "CommitAmbiguous",
        ErrorCode::NetworkFilesystemRefused => "NetworkFilesystemRefused",
        _ => "Error",
    }
}

/// Map `ErrorCode` to the operator-facing exit code documented in
/// this crate's `README.md` (exit-code table). Codes not in the spec
/// table fall through to `1` (generic error).
fn exit_code(code: ErrorCode) -> i32 {
    match code {
        ErrorCode::NotFound => 2,
        ErrorCode::PermissionDenied => 3,
        ErrorCode::PreconditionFailed => 4,
        ErrorCode::Conflict => 5,
        ErrorCode::Unsupported => 6,
        ErrorCode::InvalidArgument => 7,
        ErrorCode::Cancelled => 8,
        ErrorCode::DeadlineExceeded => 9,
        ErrorCode::Transient => 10,
        ErrorCode::ResourceExhausted => 11,
        ErrorCode::IntegrityFailure => 12,
        ErrorCode::BrokerUnavailable => 13,
        ErrorCode::AuthRequired => 14,
        ErrorCode::DirectoryNotEmpty => 15,
        ErrorCode::AlreadyExists => 16,
        ErrorCode::IncompatibleType => 17,
        ErrorCode::Locked => 18,
        // Its own number rather than the generic `1`: an operator scripting a
        // write must be able to tell "nothing happened" from "the object is
        // committed and a later stage is not", because the remedies differ
        // and one of them is destructive.
        ErrorCode::PartialCompletion => 19,
        // The same distinction one step further on: the mutation COMMITTED and
        // only the reconcile that follows it is unconfirmed. Every producer of
        // this code raises it after the change has landed — the router's
        // post-commit route-table catch-up is the in-tree one — so a script
        // that sees it must not re-run the mutation (the retry takes `NotFound`
        // for a removal, `AlreadyExists` for an add, and reads either as a real
        // failure) and must not roll back work that succeeded. The remedy is to
        // carry on and expect an address to resolve stale for a moment, which
        // is the opposite of the remedy for everything `1` otherwise names. The
        // prose saying which it was goes to stderr, where a status-checking
        // script does not look.
        ErrorCode::CommitAmbiguous => 20,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cache_commands_are_not_subcommands() {
        for name in [
            "cache-status",
            "cache-stats",
            "state-status",
            "cache-doctor",
            "cache-gc",
        ] {
            match Cli::try_parse_from(["ovstorage", name]) {
                Err(error) => assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand),
                Ok(_) => panic!("{name} parsed as a command"),
            }
        }
    }

    #[test]
    fn init_parses_with_default_path_and_force_flag() {
        let cli = Cli::try_parse_from(["ovstorage", "init"]).unwrap();
        match cli.command.unwrap() {
            Command::Init { path, force } => {
                assert_eq!(path, PathBuf::from("ovstorage.toml"));
                assert!(!force);
            }
            _ => panic!("expected init command"),
        }

        let cli = Cli::try_parse_from(["ovstorage", "init", "custom.toml", "--force"]).unwrap();
        match cli.command.unwrap() {
            Command::Init { path, force } => {
                assert_eq!(path, PathBuf::from("custom.toml"));
                assert!(force);
            }
            _ => panic!("expected init command"),
        }
    }

    #[test]
    fn stat_parses_json_flag() {
        for name in ["stat", "info"] {
            let cli = Cli::try_parse_from(["ovstorage", name, "file:///tmp/x", "--json"]).unwrap();
            assert!(matches!(
                cli.command,
                Some(Command::Stat { json: true, .. })
            ));
        }
        let cli = Cli::try_parse_from(["ovstorage", "stat", "file:///tmp/x"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Stat { json: false, .. })
        ));
    }

    #[test]
    fn stat_parses_versioned_address_flag() {
        let cli = Cli::try_parse_from(["ovstorage", "stat", "file:///tmp/a.bin"]).unwrap();
        match cli.command.unwrap() {
            Command::Stat {
                versioned_address, ..
            } => assert!(!versioned_address, "the pin is opt-in"),
            _ => panic!("expected stat command"),
        }

        // The `info` alias takes the same flag.
        let cli = Cli::try_parse_from([
            "ovstorage",
            "info",
            "--versioned-address",
            "--full-metadata",
            "file:///tmp/a.bin",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::Stat {
                address,
                full_metadata,
                versioned_address,
                ..
            } => {
                assert_eq!(address, "file:///tmp/a.bin");
                assert!(full_metadata);
                assert!(versioned_address);
            }
            _ => panic!("expected stat command"),
        }
    }

    #[test]
    fn list_parses_versioned_address_flag() {
        let cli = Cli::try_parse_from(["ovstorage", "list", "file:///tmp/"]).unwrap();
        match cli.command.unwrap() {
            Command::List {
                versioned_address, ..
            } => assert!(!versioned_address, "the pin is opt-in"),
            _ => panic!("expected list command"),
        }

        // The `ls` alias takes the same flag alongside the existing ones.
        let cli = Cli::try_parse_from([
            "ovstorage",
            "ls",
            "--recursive",
            "--versioned-address",
            "--format",
            "table",
            "file:///tmp/",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::List {
                prefix,
                recursive,
                versioned_address,
                format,
                ..
            } => {
                assert_eq!(prefix.as_deref(), Some("file:///tmp/"));
                assert!(recursive);
                assert!(versioned_address);
                assert!(matches!(format, OutputFormat::Table));
            }
            _ => panic!("expected list command"),
        }

        assert!(
            Cli::try_parse_from([
                "ovstorage",
                "list",
                "file:///tmp/",
                "--page-token",
                "opaque",
            ])
            .is_err(),
            "directory listing must not expose backend continuation tokens"
        );
    }

    #[tokio::test]
    async fn stat_and_list_forward_the_legacy_metadata_fields() {
        use ovstorage::{
            BackendFactory, InfoFields, Layer, LayerKindDescriptor, ListRequest, ListStream,
            ObjectInfo, Request, Stack, StatRequest, layers::FileBackendFactory,
        };

        #[derive(Default)]
        struct FieldProbe(std::sync::Mutex<Vec<InfoFields>>);

        #[async_trait::async_trait]
        impl Layer for FieldProbe {
            fn name(&self) -> &str {
                "file"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                FileBackendFactory.descriptor()
            }

            async fn stat(
                &self,
                request: Request<StatRequest>,
                _: Option<CancellationToken>,
            ) -> ovstorage::Result<ObjectInfo> {
                self.0.lock().unwrap().push(request.input.options.fields);
                Err(Error::new(ErrorCode::NotFound, "missing probe target"))
            }

            async fn list_stream(
                &self,
                request: Request<ListRequest>,
                _: Option<CancellationToken>,
            ) -> ovstorage::Result<ListStream> {
                self.0.lock().unwrap().push(request.input.options.fields);
                Err(Error::new(ErrorCode::NotFound, "missing probe target"))
            }
        }

        let probe = Arc::new(FieldProbe::default());
        let stack = Stack::builder("file")
            .attach("file", probe.clone())
            .build()
            .await
            .unwrap();
        let mut state = session::SessionState::build(Arc::new(stack), Default::default())
            .await
            .unwrap();
        let legacy_fields = InfoFields::SIZE
            | InfoFields::MTIME
            | InfoFields::ETAG
            | InfoFields::PERMISSIONS
            | InfoFields::MODIFIED_BY;
        for name in ["stat", "list"] {
            for with_flag in [false, true] {
                let mut args = vec!["ovstorage", name, "file:///missing/"];
                if with_flag {
                    args.push("--full-metadata");
                }
                let command = Cli::try_parse_from(args).unwrap().command.unwrap();
                let error = dispatch(command, &mut state, &CancellationToken::new())
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), ErrorCode::NotFound);
            }
        }
        assert_eq!(
            *probe.0.lock().unwrap(),
            [
                InfoFields::empty(),
                legacy_fields,
                InfoFields::empty(),
                legacy_fields
            ]
        );
    }

    #[test]
    fn exit_code_maps_documented_codes() {
        assert_eq!(exit_code(ErrorCode::NotFound), 2);
        assert_eq!(exit_code(ErrorCode::PermissionDenied), 3);
        assert_eq!(exit_code(ErrorCode::PreconditionFailed), 4);
        assert_eq!(exit_code(ErrorCode::Conflict), 5);
        assert_eq!(exit_code(ErrorCode::Unsupported), 6);
        assert_eq!(exit_code(ErrorCode::InvalidArgument), 7);
        assert_eq!(exit_code(ErrorCode::Cancelled), 8);
        assert_eq!(exit_code(ErrorCode::DeadlineExceeded), 9);
        assert_eq!(exit_code(ErrorCode::Transient), 10);
        assert_eq!(exit_code(ErrorCode::ResourceExhausted), 11);
        assert_eq!(exit_code(ErrorCode::IntegrityFailure), 12);
        assert_eq!(exit_code(ErrorCode::BrokerUnavailable), 13);
        assert_eq!(exit_code(ErrorCode::AuthRequired), 14);
        assert_eq!(exit_code(ErrorCode::DirectoryNotEmpty), 15);
        assert_eq!(exit_code(ErrorCode::AlreadyExists), 16);
        assert_eq!(exit_code(ErrorCode::IncompatibleType), 17);
        assert_eq!(exit_code(ErrorCode::Locked), 18);
        // Its own number, not the generic 1: an operator scripting a write
        // must be able to tell "nothing happened" from "the object is
        // committed and a later stage is not", because one remedy is
        // destructive. Documented in this crate's README exit-code table.
        assert_eq!(exit_code(ErrorCode::PartialCompletion), 19);
        assert_ne!(exit_code(ErrorCode::PartialCompletion), 1);
        // The same reasoning one step further on: the mutation committed and
        // only its reconcile is unconfirmed. `1` would put "the removal
        // happened, carry on" in the same bucket as "nothing happened, and the
        // reason is unclassified" — and re-running the mutation on that reading
        // is how a script turns a success into a `NotFound` it treats as
        // failure.
        assert_eq!(exit_code(ErrorCode::CommitAmbiguous), 20);
        assert_ne!(exit_code(ErrorCode::CommitAmbiguous), 1);
    }

    #[test]
    fn commit_ambiguous_has_its_own_error_name() {
        // As for `PartialCompletion`: without an arm it prints as "Error",
        // which says nothing about a mutation that landed.
        assert_eq!(
            error_code_name(ErrorCode::CommitAmbiguous),
            "CommitAmbiguous"
        );
        assert_ne!(error_code_name(ErrorCode::CommitAmbiguous), "Error");
    }

    #[test]
    fn partial_completion_has_its_own_error_name() {
        // Falls to "Error" without an explicit arm, which would be
        // indistinguishable from any unclassified code in CLI output.
        assert_eq!(
            error_code_name(ErrorCode::PartialCompletion),
            "PartialCompletion"
        );
        assert_ne!(error_code_name(ErrorCode::PartialCompletion), "Error");
    }

    #[test]
    fn read_cap_exceeded_has_its_own_error_name() {
        assert_eq!(
            error_code_name(ErrorCode::ReadCapExceeded),
            "ReadCapExceeded"
        );
    }

    #[test]
    fn exit_code_falls_through_to_one() {
        assert_eq!(exit_code(ErrorCode::Internal), 1);
        assert_eq!(exit_code(ErrorCode::NoRoute), 1);
        assert_eq!(exit_code(ErrorCode::ReadCapExceeded), 1);
    }

    #[test]
    fn tracing_is_quiet_without_observability_env() {
        assert!(!tracing_requested(&[]));
    }

    #[test]
    fn tracing_is_requested_by_log_filters() {
        assert!(tracing_requested(&[("OVSTORAGE_LOG", "info")]));
        assert!(tracing_requested(&[("RUST_LOG", "ovstorage=debug")]));
    }

    #[test]
    fn empty_log_filters_do_not_request_tracing() {
        assert!(!tracing_requested(&[("OVSTORAGE_LOG", "")]));
        assert!(!tracing_requested(&[("RUST_LOG", "")]));
    }

    #[test]
    fn tracing_is_requested_by_otlp_env() {
        assert!(tracing_requested(&[("OVSTORAGE_OTLP", "1")]));
        assert!(tracing_requested(&[(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "http://127.0.0.1:4318/v1/traces",
        )]));
        assert!(tracing_requested(&[(
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "http://127.0.0.1:4318",
        )]));
    }

    #[test]
    fn otlp_disable_env_prevents_endpoint_only_tracing() {
        assert!(!tracing_requested(&[
            ("OTEL_SDK_DISABLED", "true"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318"),
        ]));
        assert!(!tracing_requested(&[
            ("OVSTORAGE_OTLP", "0"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318"),
        ]));
    }

    fn tracing_requested(vars: &[(&str, &str)]) -> bool {
        tracing_requested_from_env_with(|name| {
            vars.iter()
                .find(|(candidate, _)| *candidate == name)
                .map(|(_, value)| OsString::from(value))
        })
    }
}
