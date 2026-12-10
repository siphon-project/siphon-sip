//! Running a script coroutine: inline where that is provably safe, on the
//! asyncio driver pool otherwise.
//!
//! An asyncio task per SIP message is expensive out of all proportion to the
//! work it wraps. Profiling the 40k proxy row moved **+23.85 % of total CPU into
//! libpython** across 606 symbols when one handler was `async def` rather than
//! `def`: Task/Future bytecode, the object churn behind it, and
//! `_Py_DecRefShared` from objects crossing between the worker and driver
//! threads. Measured end to end, a handler that awaits nothing cost 648 % peak
//! CPU through the driver pool and 317 % through this path, against 332 % for the
//! same logic written `def`.
//!
//! The safety argument is narrow on purpose. `await`, `async for` and `async
//! with` all compile to a `YIELD_VALUE` in the enclosing coroutine, so a code
//! object without one cannot suspend, and its first `send(None)` must run to
//! completion. A coroutine that *does* suspend on an asyncio future cannot be
//! recovered: probing it consumes the future the event loop needed, and handing
//! it on afterwards fails with `RuntimeError: await wasn't used with future`.
//!
//! The one suspension that can be handed on is siphon's own. A handler whose
//! every `await` is a direct call of a Rust-native siphon method is stepped
//! inline in step mode ([`crate::script::inline_step`]): an awaitable whose
//! future is ready answers without suspending, and one that is not stops the
//! step with a hand-off the rest of the handler resumes from, as a task.

use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

use dashmap::DashMap;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use tracing::{debug, error};

use crate::script::async_pool::PendingCoroutine;
use crate::script::inline_step::{self, InlineHandoff, StepRecord};

/// How a handler's coroutine is run, decided once per code object.
#[derive(Clone)]
enum Verdict {
    /// It cannot suspend: its first `send(None)` runs it to the end.
    Inline,
    /// It suspends only on siphon awaitables: stepped inline until one of them
    /// is pending.
    Step(Arc<StepRecord>),
    /// Anything else: an asyncio task from the start.
    Driver,
}

/// Verdicts for [`run_coroutine_inline`], keyed by code-object address.
///
/// The value holds a strong reference to the code object itself, which is what
/// makes the address safe to key on: a freed code object's address could be
/// reused by a later one and the verdict would then be read for the wrong
/// function. Keeping it alive makes the address unique for as long as the entry
/// exists. Bounded by the number of distinct handlers, and cleared on reload so
/// it cannot grow across them.
static INLINE_VERDICTS: OnceLock<DashMap<usize, (Py<PyAny>, Verdict)>> = OnceLock::new();

fn inline_verdicts() -> &'static DashMap<usize, (Py<PyAny>, Verdict)> {
    INLINE_VERDICTS.get_or_init(DashMap::new)
}

/// Drop the cached inline verdicts. Called on reload, where the code objects
/// the verdicts describe are replaced.
pub(crate) fn clear_inline_verdicts() {
    if let Some(cache) = INLINE_VERDICTS.get() {
        cache.clear();
    }
}

/// Whether this coroutine's code can suspend at all.
///
/// `await`, `async for` and `async with` all compile to a `YIELD_VALUE` in the
/// enclosing coroutine, so a code object without one cannot suspend — its first
/// `send(None)` must run to completion. That is what makes the inline path below
/// sound: there is no suspension to mishandle, which is precisely the problem
/// with probing a coroutine in general (a probed `await` on a real Future cannot
/// be handed back to asyncio — `RuntimeError: await wasn't used with future`).
///
/// Conservative in both directions: nested code objects are inspected too and
/// any `YIELD_VALUE` anywhere disqualifies the handler, and anything that cannot
/// be analysed is treated as suspending. A false negative costs the old dispatch
/// path; a false positive would be a correctness bug, so the inline path guards
/// against one at runtime as well.
fn coroutine_cannot_suspend(python: Python<'_>, coroutine: &Bound<'_, PyAny>) -> bool {
    matches!(verdict_for(python, coroutine), Verdict::Inline)
}

/// How `coroutine` is to be run: the cached verdict for its code object, or a
/// new one. Anything that cannot be analysed goes to the driver.
fn verdict_for(python: Python<'_>, coroutine: &Bound<'_, PyAny>) -> Verdict {
    let Ok(code) = coroutine.getattr("cr_code") else {
        return Verdict::Driver;
    };
    let key = code.as_ptr() as usize;
    if let Some(entry) = inline_verdicts().get(&key) {
        return entry.1.clone();
    }

    // The names a handler uses are resolved against the globals it runs with.
    let verdict = coroutine
        .getattr("cr_frame")
        .and_then(|frame| frame.getattr("f_globals"))
        .map(|globals| classify(python, &code, &globals))
        .unwrap_or(Verdict::Driver);
    inline_verdicts().insert(key, (code.clone().unbind(), verdict.clone()));
    let handler = || {
        code.getattr("co_qualname")
            .and_then(|value| value.extract::<String>())
            .unwrap_or_else(|_| "<unknown>".to_string())
    };
    match &verdict {
        Verdict::Inline => debug!(
            handler = %handler(),
            "async handler cannot suspend; dispatching inline without an asyncio task"
        ),
        Verdict::Step(_) => debug!(
            handler = %handler(),
            "async handler awaits only siphon APIs; stepping it inline until one waits"
        ),
        Verdict::Driver => debug!(
            handler = %handler(),
            "async handler awaits or uses more than siphon APIs; running it as an asyncio task"
        ),
    }
    verdict
}

/// The verdict for `code` read against `globals`.
fn classify(python: Python<'_>, code: &Bound<'_, PyAny>, globals: &Bound<'_, PyAny>) -> Verdict {
    match analyse_code_for_suspension(python, code, globals) {
        Ok(true) => Verdict::Inline,
        // The step analysis reads its own uses of asyncio, helpers included.
        Ok(false) => match inline_step::siphon_awaits_only(python, code, globals) {
            Some(bindings) => Verdict::Step(Arc::new(StepRecord::new(
                globals.clone().unbind(),
                bindings,
            ))),
            None => Verdict::Driver,
        },
        Err(_) => Verdict::Driver,
    }
}

/// The `asyncio` functions that need a running event loop to be called.
const LOOP_FUNCTIONS: [&str; 4] = [
    "create_task",
    "ensure_future",
    "get_running_loop",
    "get_event_loop",
];

/// Whether `code` reaches for the running event loop: a global it uses is bound
/// to one of [`LOOP_FUNCTIONS`] (`from asyncio import create_task as spawn`), or
/// to the `asyncio` module while one of their names is an attribute it uses
/// (`asyncio.create_task(...)`, `import asyncio as aio`). An attribute of that
/// name on anything else (`jobs.create_task()`) is not the loop.
///
/// The limit: this reads the names the handler's own code uses. An `await`-free
/// handler that calls a plain helper which reaches for the loop is not seen; it
/// needs an `await` of its own (see the handler documentation).
fn needs_event_loop(
    python: Python<'_>,
    code: &Bound<'_, PyAny>,
    globals: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    let asyncio = python.import("asyncio")?;
    let names: Vec<String> = code
        .getattr("co_names")?
        .try_iter()?
        .map(|name| name?.extract())
        .collect::<PyResult<_>>()?;
    let uses_loop_attribute = names
        .iter()
        .any(|name| LOOP_FUNCTIONS.contains(&name.as_str()));
    for name in &names {
        let Ok(value) = globals.get_item(name.as_str()) else {
            // Not a global: `import asyncio` inside the handler.
            if name == "asyncio" && uses_loop_attribute {
                return Ok(true);
            }
            continue;
        };
        if value.is(&asyncio) && uses_loop_attribute {
            return Ok(true);
        }
        for function in LOOP_FUNCTIONS {
            if value.is(&asyncio.getattr(function)?) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// `Ok(true)` when neither `code` nor any code object nested in it yields or
/// needs the event loop. Nested code is read whether or not it is called (a
/// nested `def` that is never called still counts): a false negative only costs
/// the driver path.
fn analyse_code_for_suspension(
    python: Python<'_>,
    code: &Bound<'_, PyAny>,
    globals: &Bound<'_, PyAny>,
) -> PyResult<bool> {
    // A handler that starts a task (`asyncio.create_task`, `ensure_future`) or
    // asks for the loop needs a running event loop, which the inline path does
    // not have: `create_task` would raise `RuntimeError: no running event loop`
    // and the handler's reply would be lost. It need not contain an `await` to
    // need one (reply, then start the follow-up work, is the usual shape).
    if needs_event_loop(python, code, globals)? {
        return Ok(false);
    }
    let dis = python.import("dis")?;
    let instructions = dis.call_method1("get_instructions", (code,))?;
    for instruction in instructions.try_iter()? {
        let name: String = instruction?.getattr("opname")?.extract()?;
        // `YIELD_VALUE` is the only way out of a coroutine frame; `SEND` and
        // `GET_AWAITABLE` always accompany one, so testing for it alone is
        // enough and does not depend on the surrounding opcode sequence.
        if name == "YIELD_VALUE" {
            return Ok(false);
        }
    }
    for constant in code.getattr("co_consts")?.try_iter()? {
        let constant = constant?;
        // Nested function bodies, comprehensions and generator expressions.
        if constant.hasattr("co_code")? && !analyse_code_for_suspension(python, &constant, globals)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Run a coroutine that provably cannot suspend, without an asyncio task.
///
/// Returns `Ok(None)` when the coroutine may suspend, leaving the caller on the
/// driver-pool path.
///
/// Worth doing because an asyncio task per message is expensive out of all
/// proportion to the work: profiling the 40k proxy row moved **+23.85 % of total
/// CPU into libpython** across 606 symbols when the same handler was `async def`
/// rather than `def` — Task/Future bytecode, the object churn behind it, and
/// `_Py_DecRefShared` from objects crossing between the worker and driver
/// threads. None of that is needed for a coroutine that completes on its first
/// step.
///
/// Public for extension crates dispatching their own `async def` handlers: call
/// it attached, on the thread that would otherwise hand the coroutine to an
/// asyncio driver, and fall back to that driver on `Ok(None)`. Safe for any
/// coroutine: one whose code can suspend is left untouched.
pub fn run_coroutine_inline<'py>(
    python: Python<'py>,
    coroutine: &Bound<'py, PyAny>,
) -> PyResult<Option<Py<PyAny>>> {
    if !coroutine_cannot_suspend(python, coroutine) {
        return Ok(None);
    }
    match send_none(python, coroutine, None)? {
        FirstSend::Returned(value) => Ok(Some(value)),
        FirstSend::Yielded(_) => Err(suspended_anyway(coroutine)),
    }
}

/// What a coroutine's first `send(None)` came to.
enum FirstSend<'py> {
    /// It ran to the end; its return value.
    Returned(Py<PyAny>),
    /// It suspended, yielding this.
    Yielded(Bound<'py, PyAny>),
}

/// Send `None` into `coroutine`, inside `context` when one is given. Its own
/// exception is the error.
fn send_none<'py>(
    python: Python<'py>,
    coroutine: &Bound<'py, PyAny>,
    context: Option<&Bound<'py, PyAny>>,
) -> PyResult<FirstSend<'py>> {
    let sent = match context {
        Some(context) => context.call_method1("run", (coroutine.getattr("send")?, python.None())),
        None => coroutine.call_method1("send", (python.None(),)),
    };
    match sent {
        Ok(yielded) => Ok(FirstSend::Yielded(yielded)),
        Err(error) if error.is_instance_of::<pyo3::exceptions::PyStopIteration>(python) => {
            // Normal completion: a coroutine returns by raising StopIteration
            // with the return value attached.
            let value = error
                .value(python)
                .getattr("value")
                .map(|value| value.unbind())
                .unwrap_or_else(|_| python.None());
            Ok(FirstSend::Returned(value))
        }
        Err(error) => Err(error),
    }
}

/// A coroutine run inline suspended where the analysis said it could not.
/// Only a bug in the analysis reaches here. The coroutine is mid-flight and
/// cannot be handed to asyncio (that is the `await wasn't used with future`
/// case), so it is closed and the call fails loudly rather than continue on a
/// half-run handler or silently drop the outcome.
fn suspended_anyway(coroutine: &Bound<'_, PyAny>) -> PyErr {
    let _ = coroutine.call_method0("close");
    let name = coroutine
        .getattr("__qualname__")
        .and_then(|value| value.extract::<String>())
        .unwrap_or_else(|_| "<unknown>".to_string());
    error!(
        handler = %name,
        "handler analysed as non-suspending suspended anyway; failing this call. \
         This is a bug in the inline dispatch analysis, not in the script."
    );
    PyRuntimeError::new_err("async handler suspended despite static analysis saying it could not")
}

/// The verdict for `coroutine`, by name, for tests elsewhere in the crate.
#[cfg(test)]
pub(crate) fn verdict_name(python: Python<'_>, coroutine: &Bound<'_, PyAny>) -> &'static str {
    match verdict_for(python, coroutine) {
        Verdict::Inline => "inline",
        Verdict::Step(_) => "step",
        Verdict::Driver => "driver",
    }
}

/// What [`step_coroutine`] did with a coroutine.
pub(crate) enum Stepped<'py> {
    /// It ran to the end here; this is its value.
    Finished(Py<PyAny>),
    /// Run this on an asyncio driver, as the handler: the coroutine itself,
    /// untouched, or the continuation of a step that stopped at a pending
    /// siphon awaitable.
    Continue(Bound<'py, PyAny>),
}

/// Run as much of `coroutine` here as can be run without an asyncio task:
/// all of it when it cannot suspend, up to its first pending siphon awaitable
/// when it awaits only those, none of it otherwise.
///
/// Stepping needs the tokio runtime the awaitables' futures run on; without
/// one the coroutine goes on whole, as before.
pub(crate) fn step_coroutine<'py>(
    python: Python<'py>,
    coroutine: &Bound<'py, PyAny>,
) -> PyResult<Stepped<'py>> {
    let record = match verdict_for(python, coroutine) {
        Verdict::Inline => {
            return match send_none(python, coroutine, None)? {
                FirstSend::Returned(value) => Ok(Stepped::Finished(value)),
                FirstSend::Yielded(_) => Err(suspended_anyway(coroutine)),
            };
        }
        Verdict::Driver => return Ok(Stepped::Continue(coroutine.clone())),
        Verdict::Step(record) => record,
    };
    if tokio::runtime::Handle::try_current().is_err() || !record.should_step() {
        return Ok(Stepped::Continue(coroutine.clone()));
    }
    let frame = coroutine.getattr("cr_frame")?;
    let globals = frame.getattr("f_globals")?;
    if !record.bindings_hold(python, &globals) {
        return Ok(Stepped::Continue(coroutine.clone()));
    }
    let Some(context) = inline_step::prepare(python, &frame)? else {
        return Ok(Stepped::Continue(coroutine.clone()));
    };
    let sent = {
        let _step = inline_step::enter();
        send_none(python, coroutine, Some(&context))?
    };
    match sent {
        FirstSend::Returned(value) => {
            record.finished();
            Ok(Stepped::Finished(value))
        }
        FirstSend::Yielded(yielded) => match yielded.cast_into::<InlineHandoff>() {
            Ok(handoff) => {
                record.handed_off();
                inline_step::continuation(python, coroutine, &handoff, &context)
                    .map(Stepped::Continue)
            }
            Err(_) => Err(suspended_anyway(coroutine)),
        },
    }
}

thread_local! {
    /// Per-thread asyncio event loop reused across `run_coroutine` calls.
    ///
    /// `crate::script::awaitable(...)` captures the asyncio
    /// loop that is running at the moment a script `await`s the bridged
    /// awaitable, then later wakes the awaiter from a Tokio worker via
    /// `loop.call_soon_threadsafe(...)`.  Driving each handler with a fresh
    /// `asyncio.run(coro)` would close that loop between handler invocations,
    /// racing the Tokio side and surfacing as `RuntimeError: Event loop is
    /// closed` (with the chained `TypeError` because the awaiter's result is
    /// never delivered).  Reusing one long-lived loop per worker thread keeps
    /// `call_soon_threadsafe` targets valid for the lifetime of the thread.
    static PYTHON_LOOP: RefCell<Option<Py<PyAny>>> = const { RefCell::new(None) };
}

/// Acquire — creating it on first use — this thread's persistent fallback
/// asyncio loop (the legacy path used when no global async pool is installed).
/// Reused across calls so `call_soon_threadsafe` targets stay valid for the
/// lifetime of the thread (see [`PYTHON_LOOP`]).
///
/// Pulled out as a named helper so the per-thread caching can be unit-tested
/// directly: the public [`run_coroutine`] entry point short-circuits to the
/// global async pool when one is installed (a process-wide `OnceLock`), which
/// would otherwise route around — and thus never populate — this fallback loop
/// whenever a sibling test installs the pool.
fn fallback_thread_loop(python: Python<'_>) -> PyResult<Py<PyAny>> {
    PYTHON_LOOP.with(|cell| {
        let mut slot = cell.borrow_mut();
        match slot.as_ref() {
            Some(handle) => Ok(handle.clone_ref(python)),
            None => {
                let asyncio = python.import("asyncio")?;
                let new_loop = asyncio.call_method0("new_event_loop")?;
                // Bind this loop to the thread for any code path that still
                // calls the (deprecated) `asyncio.get_event_loop()`.  The
                // running-loop lookup used by `pyo3_async_runtimes` is set
                // automatically by `run_until_complete`.
                asyncio.call_method1("set_event_loop", (&new_loop,))?;
                let unbound = new_loop.unbind();
                let handle = unbound.clone_ref(python);
                *slot = Some(unbound);
                Ok(handle)
            }
        }
    })
}

/// Run a Python coroutine to completion on this thread's persistent asyncio
/// event loop.
///
/// `block_in_place` lets the multi-threaded Tokio runtime steal this worker
/// for the duration of the synchronous `loop.run_until_complete(...)` call so
/// other Tokio tasks (transport I/O, timers, RTPEngine UDP, etc.) keep
/// progressing on other workers.
pub(crate) fn run_coroutine(
    python: Python<'_>,
    coroutine: &Bound<'_, pyo3::PyAny>,
) -> PyResult<()> {
    run_coroutine_value(python, coroutine).map(|_| ())
}

/// Run a Python coroutine to completion on this thread's persistent asyncio
/// event loop and return its resolved value.
///
/// Same scheduling semantics as [`run_coroutine`] — exposed separately so
/// callers that need the coroutine's return value (e.g. host extensions
/// dispatching to script handlers) don't have to re-drive the loop.
///
/// When the global async pool is installed (the production path,
/// initialised from `SiphonServer` bootstrap), the coroutine is dispatched
/// onto one of the pool's long-running asyncio loops via
/// `asyncio.run_coroutine_threadsafe`.  That path keeps the loop running
/// across handler invocations so `asyncio.create_task(...)` actually runs
/// to completion (see `script::async_pool` for details).  When no pool is
/// installed (e.g. in lightweight tests that don't need fire-and-forget
/// task semantics), we fall back to the legacy per-thread
/// `loop.run_until_complete(coro)` path below.
pub(crate) fn run_coroutine_value(
    python: Python<'_>,
    coroutine: &Bound<'_, pyo3::PyAny>,
) -> PyResult<Py<PyAny>> {
    match step_coroutine(python, coroutine)? {
        Stepped::Finished(value) => Ok(value),
        Stepped::Continue(coroutine) => drive_suspending_coroutine(python, &coroutine),
    }
}

/// What [`start_coroutine`] did with a coroutine.
pub(crate) enum CoroutineStart {
    /// It ran to the end here; this is its value.
    Finished(Py<PyAny>),
    /// It is running on an asyncio driver. The caller waits for it with
    /// [`PendingCoroutine::resume_on_executor`] and continues from there.
    Suspended(PendingCoroutine),
}

/// Start a handler's coroutine without waiting in place for it when it
/// suspends — for a caller that can be resumed later.
///
/// One that cannot suspend still runs inline, and so does every coroutine when
/// waiting in place is the only option: off an executor worker (a caller that
/// expects the work done when it returns), with no async pool installed, or
/// with no tokio runtime to wait on. Those keep [`run_coroutine_value`]'s
/// behaviour exactly.
pub(crate) fn start_coroutine(
    python: Python<'_>,
    coroutine: &Bound<'_, pyo3::PyAny>,
) -> PyResult<CoroutineStart> {
    let coroutine = match step_coroutine(python, coroutine)? {
        Stepped::Finished(value) => return Ok(CoroutineStart::Finished(value)),
        Stepped::Continue(coroutine) => coroutine,
    };
    if crate::script::py_executor::on_worker_thread()
        && tokio::runtime::Handle::try_current().is_ok()
    {
        if let Some(pool) = crate::script::async_pool::AsyncPool::global() {
            return PendingCoroutine::submit(&pool, python, &coroutine)
                .map(CoroutineStart::Suspended);
        }
    }
    drive_suspending_coroutine(python, &coroutine).map(CoroutineStart::Finished)
}

/// What [`start_handle_coroutine`] did with a coroutine.
pub(crate) enum HandleStart {
    /// It ran to the end here; this is its value.
    Finished(Py<PyAny>),
    /// It runs as a task on an asyncio driver.
    Suspended(PendingCoroutine),
    /// A driver's runner steps it, without a task.
    Direct(crate::script::runner::DriveHandle),
    /// Every runner was full: it never ran, and the call fails with this.
    Refused(PyErr),
}

/// [`start_coroutine`] for a handler called through the script handle, which
/// is where `script.direct_dispatch` applies: with it on, a coroutine that
/// suspends is stepped by its driver's runner instead of an asyncio task,
/// unless `handler` is known to use asyncio. With it off this is
/// [`start_coroutine`], unchanged.
pub(crate) fn start_handle_coroutine(
    python: Python<'_>,
    coroutine: &Bound<'_, pyo3::PyAny>,
    handler: &std::sync::Arc<Py<PyAny>>,
) -> PyResult<HandleStart> {
    if !crate::script::runner::direct_dispatch_enabled() {
        return start_coroutine(python, coroutine).map(|started| match started {
            CoroutineStart::Finished(value) => HandleStart::Finished(value),
            CoroutineStart::Suspended(pending) => HandleStart::Suspended(pending),
        });
    }
    if let Some(value) = run_coroutine_inline(python, coroutine)? {
        return Ok(HandleStart::Finished(value));
    }
    if crate::script::py_executor::on_worker_thread()
        && tokio::runtime::Handle::try_current().is_ok()
    {
        if let Some(pool) = crate::script::async_pool::AsyncPool::global() {
            return match crate::script::runner::start(
                &pool,
                python,
                coroutine,
                Some(handler),
                crate::script::runner::Admit::Bounded,
            ) {
                Ok(Some(drive)) => Ok(HandleStart::Direct(drive)),
                // A handler that uses asyncio starts as a task.
                Ok(None) => {
                    PendingCoroutine::submit(&pool, python, coroutine).map(HandleStart::Suspended)
                }
                Err(refused) => Ok(HandleStart::Refused(refused)),
            };
        }
    }
    drive_suspending_coroutine(python, coroutine).map(HandleStart::Finished)
}

/// A request or Diameter handler's coroutine that suspended, as its
/// dispatcher holds it while it waits: an asyncio task on a driver, or, with
/// `script.direct_dispatch` on, a coroutine its driver's runner steps.
pub(crate) enum PendingHandler {
    Task(PendingCoroutine),
    /// The callable names the handler if it times out.
    Direct(
        crate::script::runner::DriveHandle,
        std::sync::Arc<Py<PyAny>>,
    ),
}

/// The handler's result once a direct drive is over. Attaches only to name a
/// handler that timed out.
fn direct_result(
    waited: crate::script::runner::Waited,
    handler: &std::sync::Arc<Py<PyAny>>,
) -> PyResult<Py<PyAny>> {
    match waited {
        crate::script::runner::Waited::Settled(result) => result,
        crate::script::runner::Waited::TimedOut(timeout) => {
            let name = Python::attach(|python| {
                handler
                    .bind(python)
                    .getattr("__qualname__")
                    .and_then(|name| name.extract::<String>())
                    .unwrap_or_else(|_| "<unknown>".to_string())
            });
            Err(crate::script::runner::timeout_error(&name, timeout))
        }
    }
}

impl PendingHandler {
    /// Wait for the handler's result from async code: no executor worker is
    /// held and, unless it times out, the interpreter is not attached. On
    /// timeout the coroutine is cancelled.
    pub(crate) async fn wait(self) -> PyResult<Py<PyAny>> {
        match self {
            Self::Task(pending) => pending.wait().await,
            Self::Direct(drive, handler) => direct_result(drive.wait().await, &handler),
        }
    }

    /// Wait on a tokio task, then run `resume` with the handler's result as
    /// one queued job on the Python executor, detached. One job for the
    /// call, however often the handler awaited. See
    /// [`PendingCoroutine::resume_on_executor`].
    pub(crate) fn resume_on_executor<F>(self, resume: F)
    where
        F: FnOnce(PyResult<Py<PyAny>>) + Send + 'static,
    {
        match self {
            Self::Task(pending) => pending.resume_on_executor(resume),
            // Boxed, so the wait below is compiled once and not per caller.
            Self::Direct(drive, handler) => resume_direct(drive, handler, Box::new(resume)),
        }
    }
}

/// The continuation of a directly driven handler.
type Resume = Box<dyn FnOnce(PyResult<Py<PyAny>>) + Send>;

/// Wait for `drive` on a tokio task, then queue `resume` on the executor.
fn resume_direct(
    drive: crate::script::runner::DriveHandle,
    handler: std::sync::Arc<Py<PyAny>>,
    resume: Resume,
) {
    tokio::spawn(async move {
        let waited = drive.wait().await;
        let queued = crate::script::py_executor::spawn_queued(move || {
            resume(direct_result(waited, &handler));
        })
        .await;
        if !queued {
            error!(
                "Python executor closed while an async handler was awaiting; \
                 the work after its await cannot run"
            );
        }
    });
}

/// What [`start_handler_coroutine`] did with a coroutine.
pub(crate) enum HandlerStart {
    /// It ran to the end here; this is its value.
    Finished(Py<PyAny>),
    /// It suspended. The caller waits for it with [`PendingHandler::wait`] or
    /// [`PendingHandler::resume_on_executor`] and continues from there.
    Suspended(PendingHandler),
    /// Every runner was full: it never ran. The caller answers the request as
    /// one it sheds.
    Refused(PyErr),
}

/// [`start_coroutine`] for a request or Diameter handler, which is where
/// `script.direct_dispatch` applies: with it on, a coroutine that suspends is
/// stepped by its driver's runner instead of an asyncio task, unless
/// `handler` is known to use asyncio. With it off this is [`start_coroutine`],
/// unchanged.
///
/// `admit` says whether the coroutine is new work, which a full pool refuses,
/// or a later handler of a request that was admitted already, which is never
/// refused.
pub(crate) fn start_handler_coroutine(
    python: Python<'_>,
    coroutine: &Bound<'_, pyo3::PyAny>,
    handler: &std::sync::Arc<Py<PyAny>>,
    admit: crate::script::runner::Admit,
) -> PyResult<HandlerStart> {
    if !crate::script::runner::direct_dispatch_enabled() {
        return start_coroutine(python, coroutine).map(|started| match started {
            CoroutineStart::Finished(value) => HandlerStart::Finished(value),
            CoroutineStart::Suspended(pending) => {
                HandlerStart::Suspended(PendingHandler::Task(pending))
            }
        });
    }
    if let Some(value) = run_coroutine_inline(python, coroutine)? {
        return Ok(HandlerStart::Finished(value));
    }
    if crate::script::py_executor::on_worker_thread()
        && tokio::runtime::Handle::try_current().is_ok()
    {
        if let Some(pool) = crate::script::async_pool::AsyncPool::global() {
            return match crate::script::runner::start(
                &pool,
                python,
                coroutine,
                Some(handler),
                admit,
            ) {
                Ok(Some(drive)) => Ok(HandlerStart::Suspended(PendingHandler::Direct(
                    drive,
                    std::sync::Arc::clone(handler),
                ))),
                // A handler that uses asyncio starts as a task.
                Ok(None) => PendingCoroutine::submit(&pool, python, coroutine)
                    .map(|pending| HandlerStart::Suspended(PendingHandler::Task(pending))),
                Err(refused) => Ok(HandlerStart::Refused(refused)),
            };
        }
    }
    drive_suspending_coroutine(python, coroutine).map(HandlerStart::Finished)
}

/// Run a coroutine that may suspend to completion, blocking this thread: on
/// the async pool when one is installed, else on this thread's own loop.
#[allow(clippy::disallowed_methods)] // drives an asyncio loop attached: bytecode reaches safe points
fn drive_suspending_coroutine(
    python: Python<'_>,
    coroutine: &Bound<'_, pyo3::PyAny>,
) -> PyResult<Py<PyAny>> {
    if let Some(value) = crate::script::async_pool::run_coroutine_via_pool(python, coroutine)? {
        return Ok(value);
    }
    let loop_handle = fallback_thread_loop(python)?;

    let bound_loop = loop_handle.bind(python);
    let result = tokio::task::block_in_place(|| {
        bound_loop.call_method1("run_until_complete", (coroutine,))
    })?;
    Ok(result.unbind())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Build a coroutine from `source` (which must define `handler`) and ask
    /// whether the inline path claims it cannot suspend.
    fn inline_verdict_for(source: &str) -> bool {
        Python::initialize();
        Python::attach(|python| {
            let module = PyModule::from_code(
                python,
                &std::ffi::CString::new(source).unwrap(),
                &std::ffi::CString::new("verdict_probe.py").unwrap(),
                &std::ffi::CString::new("verdict_probe").unwrap(),
            )
            .unwrap();
            let coroutine = module.getattr("handler").unwrap().call0().unwrap();
            let verdict = coroutine_cannot_suspend(python, &coroutine);
            // Never leave the probe coroutine un-run; an un-awaited coroutine
            // emits a RuntimeWarning that would pollute unrelated tests.
            let _ = coroutine.call_method0("close");
            verdict
        })
    }

    /// A name bound to `asyncio.create_task` under another name still needs the
    /// loop, and `aio.create_task` through an aliased module does too.
    #[test]
    fn inline_analysis_resolves_the_names_against_the_handlers_globals() {
        assert!(!inline_verdict_for(
            "from asyncio import create_task as spawn\nasync def work():\n    pass\nasync def handler():\n    spawn(work())\n"
        ));
        assert!(!inline_verdict_for(
            "import asyncio as aio\nasync def work():\n    pass\nasync def handler():\n    aio.create_task(work())\n"
        ));
        assert!(!inline_verdict_for(
            "import asyncio\nasync def handler():\n    asyncio.get_running_loop()\n"
        ));
    }

    /// `create_task` on something that is not asyncio is not the event loop: the
    /// handler stays on the inline path.
    #[test]
    fn inline_analysis_leaves_another_create_task_inline() {
        assert!(inline_verdict_for(
            "class Jobs:\n    def create_task(self, job):\n        return job\njobs = Jobs()\nasync def handler():\n    jobs.create_task(1)\n"
        ));
        // A module that merely has the name is not asyncio's.
        assert!(inline_verdict_for(
            "import json\ncreate_task = json.dumps\nasync def handler():\n    create_task(1)\n"
        ));
    }

    /// The verdict is made once per code object: a later change to the globals
    /// it was read against does not redo the analysis.
    #[test]
    fn inline_analysis_is_made_once_per_code_object() {
        Python::initialize();
        Python::attach(|python| {
            let module = PyModule::from_code(
                python,
                &std::ffi::CString::new(
                    "class Jobs:\n    def create_task(self, job):\n        return job\ntarget = Jobs()\nasync def handler():\n    target.create_task(1)\n",
                )
                .unwrap(),
                &std::ffi::CString::new("verdict_cache_probe.py").unwrap(),
                &std::ffi::CString::new("verdict_cache_probe").unwrap(),
            )
            .unwrap();
            let handler = module.getattr("handler").unwrap();
            let first = handler.call0().unwrap();
            assert!(coroutine_cannot_suspend(python, &first));
            let _ = first.call_method0("close");
            // Were the analysis redone, `target` being asyncio now would flip it.
            module
                .setattr("target", python.import("asyncio").unwrap())
                .unwrap();
            let second = handler.call0().unwrap();
            assert!(coroutine_cannot_suspend(python, &second));
            let _ = second.call_method0("close");
        });
    }

    /// The analysis must say "cannot suspend" only when that is actually true.
    ///
    /// The false-positive direction is the dangerous one: claiming a
    /// suspending handler cannot suspend runs it inline, and a coroutine that
    /// then yields cannot be handed to asyncio at all. So every shape that can
    /// suspend is listed here, including the ones that hide the `await` inside a
    /// branch never taken, a comprehension, or a nested body.
    #[test]
    fn inline_analysis_rejects_everything_that_can_suspend() {
        let suspending = [
        ("plain await", "import asyncio\nasync def handler():\n    await asyncio.sleep(0)\n"),
        // The shape that caused the 1.10.0 regression: the `await` sits on
        // a branch a given message never reaches. The condition is a module
        // global rather than a literal, because CPython constant-folds
        // `if False:` away entirely — such a coroutine really cannot
        // suspend, and the analysis is right to say so.
        (
            "await on a branch this call does not take",
            "import asyncio\nNEVER = False\nasync def handler():\n    if NEVER:\n        await asyncio.sleep(0)\n    return 1\n",
        ),
        (
            "async for",
            "async def gen():\n    yield 1\nasync def handler():\n    async for _ in gen():\n        pass\n",
        ),
        (
            "async with",
            "class Ctx:\n    async def __aenter__(self):\n        return self\n    async def __aexit__(self, *a):\n        return False\nasync def handler():\n    async with Ctx():\n        pass\n",
        ),
        (
            "await inside a comprehension",
            "import asyncio\nasync def one():\n    await asyncio.sleep(0)\n    return 1\nasync def handler():\n    return [await one() for _ in range(1)]\n",
        ),
        // No `await` at all, but `create_task` needs the running loop the
        // inline path does not have (reply, then start follow-up work).
        (
            "create_task without an await",
            "import asyncio\nasync def work():\n    pass\nasync def handler():\n    asyncio.create_task(work())\n",
        ),
        (
            "ensure_future without an await",
            "import asyncio\nasync def work():\n    pass\nasync def handler():\n    asyncio.ensure_future(work())\n",
        ),
        (
            "await inside a nested async def",
            "import asyncio\nasync def handler():\n    async def inner():\n        await asyncio.sleep(0)\n    return inner\n",
        ),
    ];
        for (label, source) in suspending {
            assert!(
                !inline_verdict_for(source),
                "{label}: analysed as non-suspending, which would run it inline and \
             leave a yielded coroutine that asyncio cannot accept"
            );
        }
    }

    /// And it must actually fire for the handlers it exists for, or it is a
    /// no-op that only looks like an optimisation.
    #[test]
    fn inline_analysis_accepts_handlers_that_cannot_suspend() {
        let non_suspending = [
        ("bare return", "async def handler():\n    return 42\n"),
        (
            "real work, no await",
            "async def handler():\n    total = 0\n    for index in range(10):\n        total += index\n    return total\n",
        ),
        (
            "calls a sync helper",
            "def helper(value):\n    return value * 2\nasync def handler():\n    return helper(21)\n",
        ),
        (
            "sync comprehension",
            "async def handler():\n    return [index for index in range(4)]\n",
        ),
    ];
        for (label, source) in non_suspending {
            assert!(
                inline_verdict_for(source),
                "{label}: analysed as suspending, so the inline path never fires"
            );
        }
    }

    /// The verdict cache must be keyed per code object, not per call.
    ///
    /// It holds a strong reference to every code object it has judged, which is
    /// what makes keying on the address safe. If it grew per invocation it would
    /// retain a Python object per message, so this dispatches one handler many
    /// times and checks the cache did not grow with them.
    ///
    /// The bound is loose rather than exact because the cache is process-wide and
    /// sibling tests in this binary populate it concurrently. Loose is still
    /// decisive: per-call growth would add 500 entries, and no amount of
    /// parallel-test noise resembles that.
    #[test]
    fn inline_verdict_cache_is_bounded_per_handler() {
        Python::initialize();
        Python::attach(|python| {
            let module = PyModule::from_code(
                python,
                &std::ffi::CString::new("async def handler():\n    return 7\n").unwrap(),
                &std::ffi::CString::new("cache_probe.py").unwrap(),
                &std::ffi::CString::new("cache_probe").unwrap(),
            )
            .unwrap();
            let handler = module.getattr("handler").unwrap();

            let before = inline_verdicts().len();
            const DISPATCHES: usize = 500;
            for _ in 0..DISPATCHES {
                let coroutine = handler.call0().unwrap();
                let value = run_coroutine_inline(python, &coroutine)
                    .expect("inline dispatch failed")
                    .expect("this handler cannot suspend, so it must run inline");
                assert_eq!(value.bind(python).extract::<i64>().unwrap(), 7);
            }
            let growth = inline_verdicts().len().saturating_sub(before);

            assert!(
                growth < DISPATCHES / 10,
                "{DISPATCHES} dispatches of one handler grew the cache by {growth}; \
                 keyed per call rather than per code object, it would retain a code \
                 object per message"
            );
        });
    }

    /// The inline path must return the coroutine's value and propagate its
    /// exceptions, exactly as the driver-pool path does.
    #[test]
    fn inline_path_returns_values_and_propagates_exceptions() {
        Python::initialize();
        Python::attach(|python| {
            let module = PyModule::from_code(
            python,
            &std::ffi::CString::new(
                "async def ok():\n    return {'a': 1}\nasync def boom():\n    raise ValueError('inline boom')\n",
            )
            .unwrap(),
            &std::ffi::CString::new("inline_probe.py").unwrap(),
            &std::ffi::CString::new("inline_probe").unwrap(),
        )
        .unwrap();

            let coroutine = module.getattr("ok").unwrap().call0().unwrap();
            let value = run_coroutine_inline(python, &coroutine)
                .expect("inline dispatch failed")
                .expect("a non-suspending coroutine must take the inline path");
            let extracted: std::collections::HashMap<String, i64> =
                value.bind(python).extract().unwrap();
            assert_eq!(extracted.get("a"), Some(&1));

            let coroutine = module.getattr("boom").unwrap().call0().unwrap();
            let error = run_coroutine_inline(python, &coroutine)
                .expect_err("the handler's exception must propagate, not be swallowed");
            assert!(
                error.to_string().contains("inline boom"),
                "the original exception must survive, got: {error}"
            );
        });
    }

    /// The fallback (no-pool) path must reuse the same per-thread asyncio
    /// loop across calls; tearing the loop down between calls is exactly what
    /// creates the closed-loop race.
    ///
    /// Exercises `fallback_thread_loop` directly rather than going through
    /// `run_coroutine`: the public entry point short-circuits to the global
    /// async pool when a sibling test has installed it (a process-wide
    /// `OnceLock`), which would route around — and thus never populate — the
    /// per-thread fallback loop this test verifies.  Both calls run on the
    /// same thread inside one `Python::attach`, so they share the thread-local.
    #[test]
    fn fallback_loop_is_reused_across_calls() {
        Python::initialize();
        Python::attach(|python| {
            let first = fallback_thread_loop(python).expect("first fallback loop");
            let second = fallback_thread_loop(python).expect("second fallback loop");
            assert_eq!(
                first.bind(python).as_ptr() as usize,
                second.bind(python).as_ptr() as usize,
                "the same per-thread fallback asyncio loop must be reused across calls"
            );
        });
    }
}
