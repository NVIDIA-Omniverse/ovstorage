// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Captured `tracing` events for tests, correct under the parallel test
//! harness.
//!
//! A log line is the whole operator-facing signal for many diagnostics, so
//! tests assert on the line itself. Every capture in the workspace goes
//! through this crate rather than installing a subscriber of its own,
//! because a capture built on `tracing`'s defaults is subject to its
//! callsite-interest cache:
//!
//! - `tracing` resolves a callsite's interest the first time any thread hits
//!   it and caches the answer process-wide. While no global subscriber is
//!   published, a thread with no subscriber of its own resolves it against
//!   the no-op dispatcher and caches `never`; the event is then dropped at
//!   the macro on every thread, including one with a scoped capture
//!   (`tracing::subscriber::set_default` / `with_default`) installed.
//! - Publishing a global subscriber later does not close that: the rebuild
//!   that `Dispatch::new` runs happens before the global is published, so a
//!   callsite another thread registers in between is still resolved against
//!   the no-op dispatcher and stays `never`.
//!
//! This crate therefore installs one process-wide subscriber in a static
//! constructor, before `main` and so before the harness starts any test
//! thread or any callsite can register. Every callsite resolves against it,
//! and nothing a test does afterwards can make an event invisible to it. The
//! subscriber records nothing unless a capture is live:
//!
//! - [`ThreadLogs`] records the events the calling thread emits. It is exact
//!   for synchronous code and for `#[tokio::test]` on its default
//!   current-thread runtime, whose tasks all run on the test thread.
//! - [`ProcessLogs`] records the events every thread emits, for code that
//!   logs from runtime workers or its own threads. Tests running in parallel
//!   emit into it too, so a test selects its own events by content.
//!
//! A test binary that links this crate cannot install another global
//! subscriber: this crate's is already published before `main`, so the other
//! `set_global_default` fails and a `try_init` silently does nothing. Code
//! under test that installs its own subscriber belongs in a binary that does
//! not link this crate.

use std::cell::RefCell;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::ThreadId;

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};
use tracing_subscriber::registry::LookupSpan;

/// One recorded event: its metadata, the emitting thread, and every field of
/// the event and of the spans it sits inside, each rendered with `Debug`.
///
/// `Debug` renders a string field recorded as a value in quotes
/// (`plugin = "azure"` is `plugin="azure"`) and a `%`-formatted field or the
/// message without them.
#[derive(Clone, Debug)]
pub struct CapturedEvent {
    metadata: &'static Metadata<'static>,
    thread: ThreadId,
    fields: Vec<(&'static str, String)>,
    span_fields: Vec<(&'static str, String)>,
    rendered: String,
}

impl CapturedEvent {
    pub fn level(&self) -> Level {
        *self.metadata.level()
    }

    pub fn target(&self) -> &'static str {
        self.metadata.target()
    }

    /// The callsite's metadata, for asserting what a filter would admit:
    /// `Subscriber::enabled` on a filtered subscriber answers for it without
    /// that subscriber being installed.
    pub fn metadata(&self) -> &'static Metadata<'static> {
        self.metadata
    }

    pub fn thread(&self) -> ThreadId {
        self.thread
    }

    /// The event's own fields in emission order, `message` included.
    pub fn fields(&self) -> &[(&'static str, String)] {
        &self.fields
    }

    /// The fields of the spans the event sits inside, innermost span first.
    pub fn span_fields(&self) -> &[(&'static str, String)] {
        &self.span_fields
    }

    /// One of the event's own fields, as rendered.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| *field == name)
            .map(|(_, value)| value.as_str())
    }

    /// One of the event's own fields with any `Debug` quoting removed, so a
    /// value compares alike whether it was recorded with `%` or as a string.
    pub fn field_text(&self, name: &str) -> Option<&str> {
        self.field(name).map(|value| value.trim_matches('"'))
    }

    pub fn message(&self) -> Option<&str> {
        self.field("message")
    }

    /// `LEVEL target name=value …`: the event's fields, then its spans'.
    pub fn rendered(&self) -> &str {
        &self.rendered
    }
}

impl fmt::Display for CapturedEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.rendered)
    }
}

/// The events one capture has recorded, shared by [`ThreadLogs`] and
/// [`ProcessLogs`], which dereference to it.
#[derive(Default)]
pub struct Recording(Mutex<Vec<CapturedEvent>>);

impl Recording {
    fn guard(&self) -> MutexGuard<'_, Vec<CapturedEvent>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, event: CapturedEvent) {
        self.guard().push(event);
    }

    /// Every event recorded so far, in emission order.
    pub fn events(&self) -> Vec<CapturedEvent> {
        self.guard().clone()
    }

    /// Every event recorded at `level`.
    pub fn events_at(&self, level: Level) -> Vec<CapturedEvent> {
        self.guard()
            .iter()
            .filter(|event| event.level() == level)
            .cloned()
            .collect()
    }

    /// Every event that carries `field`.
    pub fn events_with(&self, field: &str) -> Vec<CapturedEvent> {
        self.guard()
            .iter()
            .filter(|event| event.field(field).is_some())
            .cloned()
            .collect()
    }

    /// Every event recorded so far, rendered (see [`CapturedEvent::rendered`]).
    pub fn lines(&self) -> Vec<String> {
        self.guard()
            .iter()
            .map(|event| event.rendered.clone())
            .collect()
    }

    /// Every rendered event at `level` that contains `needle`.
    pub fn matching(&self, level: Level, needle: &str) -> Vec<String> {
        self.guard()
            .iter()
            .filter(|event| event.level() == level && event.rendered.contains(needle))
            .map(|event| event.rendered.clone())
            .collect()
    }

    /// Every rendered WARN event.
    pub fn warnings(&self) -> Vec<String> {
        self.matching(Level::WARN, "")
    }

    /// Discard everything recorded so far; recording continues.
    pub fn clear(&self) {
        self.guard().clear();
    }
}

thread_local! {
    /// The live [`ThreadLogs`] recording of this thread, if any.
    static THREAD_RECORDING: RefCell<Option<Arc<Recording>>> = const { RefCell::new(None) };
}

/// The live [`ProcessLogs`] recordings. [`PROCESS_CAPTURES`] mirrors its
/// length so an event with nobody listening skips the lock.
static PROCESS_RECORDINGS: Mutex<Vec<Arc<Recording>>> = Mutex::new(Vec::new());
static PROCESS_CAPTURES: AtomicUsize = AtomicUsize::new(0);

fn process_recordings() -> MutexGuard<'static, Vec<Arc<Recording>>> {
    PROCESS_RECORDINGS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Records the events the calling thread emits, from [`ThreadLogs::start`]
/// until the value drops.
///
/// The recording belongs to the thread, so the handle is `!Send`: moved to
/// another thread, its drop would clear that thread's slot and leave this
/// one recording. One capture per thread at a time; a nested start panics
/// rather than taking over the first capture's recording.
pub struct ThreadLogs {
    recording: Arc<Recording>,
    _bound_to_thread: PhantomData<*const ()>,
}

impl ThreadLogs {
    /// Start recording this thread's events.
    pub fn start() -> Self {
        ensure_installed();
        let recording = Arc::new(Recording::default());
        THREAD_RECORDING.with(|slot| {
            let mut slot = slot.borrow_mut();
            assert!(
                slot.is_none(),
                "this thread already has a live ThreadLogs; a second one would take over \
                 its recording and leave the first with nothing to assert on"
            );
            *slot = Some(Arc::clone(&recording));
        });
        Self {
            recording,
            _bound_to_thread: PhantomData,
        }
    }

    /// The recording itself, to hand to code that cannot borrow the handle
    /// (a spawned future, a closure that must be `Send`). It keeps what was
    /// recorded after the handle drops; recording stops with the handle.
    pub fn recording(&self) -> Arc<Recording> {
        Arc::clone(&self.recording)
    }
}

impl Deref for ThreadLogs {
    type Target = Recording;

    fn deref(&self) -> &Recording {
        &self.recording
    }
}

impl Drop for ThreadLogs {
    fn drop(&mut self) {
        // `try_with`: a handle dropped during thread teardown finds the local
        // already gone, and there is nothing left to clear.
        let _ = THREAD_RECORDING.try_with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot
                .as_ref()
                .is_some_and(|live| Arc::ptr_eq(live, &self.recording))
            {
                *slot = None;
            }
        });
    }
}

/// Run `body` under a fresh [`ThreadLogs`] and return its result with every
/// event the calling thread emitted while it ran.
pub fn capture<R>(body: impl FnOnce() -> R) -> (R, Vec<CapturedEvent>) {
    let logs = ThreadLogs::start();
    let out = body();
    (out, logs.events())
}

/// Records the events every thread emits, from [`ProcessLogs::start`] until
/// the value drops. Any number may be live at once; each records everything.
pub struct ProcessLogs {
    recording: Arc<Recording>,
}

impl ProcessLogs {
    /// Start recording every thread's events.
    pub fn start() -> Self {
        ensure_installed();
        let recording = Arc::new(Recording::default());
        let mut live = process_recordings();
        live.push(Arc::clone(&recording));
        PROCESS_CAPTURES.store(live.len(), Ordering::Release);
        Self { recording }
    }

    /// The recording itself; see [`ThreadLogs::recording`].
    pub fn recording(&self) -> Arc<Recording> {
        Arc::clone(&self.recording)
    }
}

impl Deref for ProcessLogs {
    type Target = Recording;

    fn deref(&self) -> &Recording {
        &self.recording
    }
}

impl Drop for ProcessLogs {
    fn drop(&mut self) {
        let mut live = process_recordings();
        live.retain(|recording| !Arc::ptr_eq(recording, &self.recording));
        PROCESS_CAPTURES.store(live.len(), Ordering::Release);
    }
}

/// The outcome of the one install, kept so a failed install reports its
/// reason from every capture start, not only the first.
static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();
static INSTALLED_BEFORE_MAIN: AtomicBool = AtomicBool::new(false);

fn install() -> &'static Result<(), String> {
    INSTALLED.get_or_init(|| {
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(CaptureLayer))
            .map_err(|error| error.to_string())
    })
}

#[ctor::ctor]
fn install_before_main() {
    // No other thread exists yet and no callsite has registered, so every
    // callsite in the process resolves its interest against this subscriber.
    if install().is_ok() {
        INSTALLED_BEFORE_MAIN.store(true, Ordering::Release);
    }
}

/// Whether the capture subscriber was published before `main`, which is
/// what makes every capture in the binary exact. A linker that discards the
/// static constructor leaves this `false`; captures then install the
/// subscriber on first use and re-resolve every callsite against it.
pub fn installed_before_main() -> bool {
    INSTALLED_BEFORE_MAIN.load(Ordering::Acquire)
}

fn ensure_installed() {
    if let Err(error) = install() {
        panic!(
            "another global tracing subscriber is already installed in this test binary \
             ({error}); ovstorage-test-log owns the global subscriber, so record through \
             ThreadLogs or ProcessLogs instead of installing one"
        );
    }
    if !installed_before_main() {
        // A callsite resolved against the no-op dispatcher before the
        // subscriber was published is still cached `never`.
        tracing::callsite::rebuild_interest_cache();
    }
}

/// The global subscriber's one layer. Span fields are kept for every span so
/// an event emitted under a span opened before a capture started still
/// carries them.
struct CaptureLayer;

/// A span's rendered fields, stored in its registry extensions.
struct SpanFields(Vec<(&'static str, String)>);

impl<S> Layer<S> for CaptureLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut fields = FieldRenderer::default();
        attrs.record(&mut fields);
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(SpanFields(fields.0));
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        // Rendered before the extensions are locked: a field's `Debug` may
        // itself emit an event under this span, which reads them.
        let mut fields = FieldRenderer::default();
        values.record(&mut fields);
        if let Some(span) = ctx.span(id) {
            let mut extensions = span.extensions_mut();
            match extensions.get_mut::<SpanFields>() {
                Some(existing) => existing.0.extend(fields.0),
                None => extensions.insert(SpanFields(fields.0)),
            }
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        // `try_with`: a thread tearing down its locals may still log.
        let on_thread = THREAD_RECORDING
            .try_with(|slot| slot.borrow().clone())
            .ok()
            .flatten();
        let process_wide = PROCESS_CAPTURES.load(Ordering::Acquire) > 0;
        if on_thread.is_none() && !process_wide {
            return;
        }
        // Rendered with no lock held: a field's `Debug` may itself log.
        let captured = render(event, &ctx);
        if process_wide {
            let live = process_recordings().clone();
            for recording in live {
                recording.push(captured.clone());
            }
        }
        if let Some(recording) = on_thread {
            recording.push(captured);
        }
    }
}

fn render<S>(event: &Event<'_>, ctx: &Context<'_, S>) -> CapturedEvent
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let mut fields = FieldRenderer::default();
    event.record(&mut fields);
    let mut span_fields = Vec::new();
    if let Some(scope) = ctx.event_scope(event) {
        for span in scope {
            if let Some(recorded) = span.extensions().get::<SpanFields>() {
                span_fields.extend(recorded.0.iter().cloned());
            }
        }
    }
    let metadata = event.metadata();
    let mut rendered = format!("{} {}", metadata.level(), metadata.target());
    for (name, value) in fields.0.iter().chain(&span_fields) {
        use std::fmt::Write as _;
        let _ = write!(rendered, " {name}={value}");
    }
    CapturedEvent {
        metadata,
        thread: std::thread::current().id(),
        fields: fields.0,
        span_fields,
        rendered,
    }
}

#[derive(Default)]
struct FieldRenderer(Vec<(&'static str, String)>);

impl Visit for FieldRenderer {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.push((field.name(), format!("{value:?}")));
    }
}

#[cfg(test)]
mod tests;
