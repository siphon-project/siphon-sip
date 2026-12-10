//! Stepping an awaiting handler inline, on the worker that called it, as far
//! as its siphon awaitables are already resolved.
//!
//! [`super::inline_dispatch`] runs a coroutine without an asyncio task when its
//! code cannot suspend at all. That leaves out the handler that awaits a siphon
//! API whose answer is ready at once: `await auth.require_digest(...)` against
//! the static credential backend, with a supplied password or HA1, or on the
//! 401 leg where there is nothing to check. Each such message paid a task, a
//! hand-over to a driver thread and a hand-back, about twice the CPU of the
//! same work done inline, and on the default script's REGISTER path that was
//! enough to make the digest rows retransmit under load from 1.10.0 on.
//!
//! So a handler whose every `await` is a direct call of a Rust-native siphon
//! method ([`siphon_awaits_only`]) takes its first step here, in step mode:
//!
//! - [`step_awaitable`] polls the API's Rust future once, detached. Ready, the
//!   value is built here and the `await` returns it without suspending.
//! - Pending, the half-polled future moves into an [`InlineHandoff`] and the
//!   `await` yields that, and only that. The coroutine stops there; the caller
//!   gets a continuation to run as an ordinary asyncio task,
//!   which resumes the same future on the driver and steps the rest of the
//!   handler exactly as a task always did.
//!
//! Step mode never asks for an event loop, and the analysis admits no `await`
//! of anything else, so a handler never meets a missing loop on the worker.
//! A handler whose first await is pending call after call would pay the step
//! and the task both; [`StepRecord`] stops stepping it after a run of
//! hand-offs, and tries again now and then.

use std::cell::Cell;
use std::ffi::CString;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};

use super::runner::{AwaitableFuture, BuildValue};

thread_local! {
    /// Set while this thread runs a coroutine's first step inline.
    static IN_STEP: Cell<bool> = const { Cell::new(false) };
}

/// Whether this thread is stepping a coroutine inline right now.
pub(crate) fn active() -> bool {
    IN_STEP.with(Cell::get)
}

/// Step mode for as long as it lives. Restores what was there before, so a
/// nested step (a handler that dispatches another handler) unwinds cleanly.
pub(crate) struct StepGuard {
    previous: bool,
}

pub(crate) fn enter() -> StepGuard {
    let previous = IN_STEP.with(|flag| flag.replace(true));
    StepGuard { previous }
}

impl Drop for StepGuard {
    fn drop(&mut self) {
        let previous = self.previous;
        IN_STEP.with(|flag| flag.set(previous));
    }
}

/// A siphon awaitable's Rust future that was still pending when a handler's
/// inline step reached it, carried from the worker to the driver that runs the
/// rest of the handler.
///
/// Moved, never re-created: the future has been polled once and may have
/// started its work (sent a request, taken a lock), so running it again would
/// do that twice. Dropped without being resumed, it cancels the work, as
/// dropping any awaitable's future does.
#[pyclass(frozen, name = "InlineHandoff")]
pub(crate) struct InlineHandoff {
    future: Mutex<Option<AwaitableFuture>>,
}

#[pymethods]
impl InlineHandoff {
    /// The future as an asyncio awaitable on the running loop. Called once,
    /// on the driver, by the continuation or by an awaitable awaited after
    /// the step.
    fn resume<'py>(&self, python: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let future = self
            .future
            .lock()
            .map_err(|_| PyRuntimeError::new_err("inline hand-off lock poisoned"))?
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("a siphon awaitable was awaited twice"))?;
        super::blocking::awaitable(python, async move {
            let build = future.await;
            Ok(super::Deferred::new(move |python| {
                build(python).map(|value| value.into_bound(python))
            }))
        })
    }
}

/// What a siphon awaitable is in step mode: its value already, or a hand-off.
pub(crate) fn step_awaitable(
    python: Python<'_>,
    mut future: AwaitableFuture,
) -> PyResult<Bound<'_, PyAny>> {
    // Detached: the first poll is the future's own synchronous prefix, which
    // may take a lock another attached thread waits on, and must not hold
    // this thread out of a stop-the-world while it does. In the runtime's
    // context, so a future that registers a timer or a socket finds one.
    let polled = python.detach(|| {
        let _runtime = pyo3_async_runtimes::tokio::get_runtime().enter();
        let mut context = Context::from_waker(Waker::noop());
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            future.as_mut().poll(&mut context)
        }))
    });
    let helpers = helpers(python)?;
    match polled {
        Ok(Poll::Ready(build)) => match build(python) {
            Ok(value) => helpers.ready.bind(python).call1((value,)),
            Err(error) => helpers.fail.bind(python).call1((error.into_value(python),)),
        },
        Ok(Poll::Pending) => {
            let handoff = Py::new(
                python,
                InlineHandoff {
                    future: Mutex::new(Some(future)),
                },
            )?;
            helpers.pending.bind(python).call1((handoff,))
        }
        Err(_panic) => helpers
            .fail
            .bind(python)
            .call1((PyRuntimeError::new_err("rust future panicked").into_value(python),)),
    }
}

/// Erase `future` to the type [`step_awaitable`] takes. One boxing per call,
/// so nothing behind it is compiled per awaitable API.
pub(crate) fn erase<F, T>(future: F) -> AwaitableFuture
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: for<'a> IntoPyObject<'a> + Send + 'static,
{
    Box::pin(async move {
        let build: BuildValue = match future.await {
            Ok(value) => Box::new(move |python| {
                use pyo3::IntoPyObjectExt;
                value.into_py_any(python)
            }),
            Err(error) => Box::new(move |_python| Err(error)),
        };
        build
    })
}

/// A copy of this thread's context, for a step to run its handler in, or
/// `None` when a value the handler's `frame` starts with (an argument, a
/// default) is not one a step can hand it. A task runs its coroutine in a
/// copy too, so what a handler sets in a context variable stays with that
/// handler, and not with the worker.
pub(crate) fn prepare<'py>(
    python: Python<'py>,
    frame: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let context = helpers(python)?.prepare.bind(python).call1((frame,))?;
    Ok((!context.is_none()).then_some(context))
}

/// The coroutine that runs the rest of a handler whose step stopped at
/// `handoff`, in the `context` the step ran it in, for the caller to run as it
/// would have run the handler.
pub(crate) fn continuation<'py>(
    python: Python<'py>,
    coroutine: &Bound<'py, PyAny>,
    handoff: &Bound<'py, InlineHandoff>,
    context: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    helpers(python)?
        .continue_handler
        .bind(python)
        .call1((coroutine, handoff, context))
}

/// A global a stepped handler reads: the globals it is looked up in, its
/// name, and the value the verdict was read against.
pub(crate) struct Binding {
    scope: Py<PyDict>,
    name: Py<PyString>,
    value: Py<PyAny>,
}

impl Binding {
    /// Whether `name` still resolves, as `LOAD_GLOBAL` resolves it, to the
    /// value the verdict was read against.
    fn holds(&self, python: Python<'_>) -> bool {
        let scope = self.scope.bind(python);
        let name = self.name.bind(python);
        let current = match scope.get_item(name) {
            Ok(Some(current)) => current,
            Ok(None) => match scope.get_item("__builtins__") {
                Ok(Some(builtins)) => match builtins.cast::<PyDict>() {
                    Ok(builtins) => match builtins.get_item(name) {
                        Ok(Some(current)) => current,
                        _ => return false,
                    },
                    Err(_) => match builtins.getattr(name) {
                        Ok(current) => current,
                        Err(_) => return false,
                    },
                },
                _ => return false,
            },
            Err(_) => return false,
        };
        current.is(&self.value)
    }
}

/// The globals `code` reads, when every `await` in it and in the code nested
/// in it is a direct call of a Rust-native method of a siphon namespace, which
/// step mode can answer, and everything it reads (its own helper functions
/// included) is something a step can run without an event loop. Read once per
/// code object; `None` for anything it cannot read.
pub(crate) fn siphon_awaits_only(
    python: Python<'_>,
    code: &Bound<'_, PyAny>,
    globals: &Bound<'_, PyAny>,
) -> Option<Vec<Binding>> {
    let siphon = siphon_module(python).ok()?;
    let read = helpers(python)
        .and_then(|helpers| {
            helpers
                .siphon_awaits_only
                .bind(python)
                .call1((code, globals, siphon))
        })
        .ok()?;
    if read.is_none() {
        return None;
    }
    let mut bindings = Vec::new();
    for entry in read.try_iter().ok()? {
        let (scope, name, value): (Bound<'_, PyDict>, Bound<'_, PyString>, Bound<'_, PyAny>) =
            entry.ok()?.extract().ok()?;
        bindings.push(Binding {
            scope: scope.unbind(),
            name: name.unbind(),
            value: value.unbind(),
        });
    }
    Some(bindings)
}

/// The module whose namespaces count as siphon's: `sys.modules["siphon"]`.
/// Its namespace singletons are the same objects across reloads, so a verdict
/// read against one module holds for the next.
fn siphon_module(python: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    #[cfg(test)]
    if let Some(module) = tests::SIPHON_FOR_TEST.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|module| module.clone_ref(python))
    }) {
        return Ok(module.into_bound(python));
    }
    python.import("siphon").map(Bound::into_any)
}

/// After this many hand-offs in a row a handler is run as a task from the
/// start, without a step first.
const DEMOTE_AFTER: u32 = 64;

/// A demoted handler is stepped again once every this many calls, so one that
/// stops waiting (a cache that warmed, a backend switched) gets stepped again.
const REPROBE_EVERY: u32 = 1024;

/// How stepping has gone for one handler, and the globals its verdict was
/// read against.
pub(crate) struct StepRecord {
    /// The globals the handler's code was read with.
    globals: Py<PyAny>,
    bindings: Vec<Binding>,
    handoffs_in_a_row: AtomicU32,
    skipped: AtomicU32,
}

impl StepRecord {
    pub(crate) fn new(globals: Py<PyAny>, bindings: Vec<Binding>) -> Self {
        Self {
            globals,
            bindings,
            handoffs_in_a_row: AtomicU32::new(0),
            skipped: AtomicU32::new(0),
        }
    }

    /// Whether this call runs with the globals the verdict was read with, and
    /// every global it read still names what it named then. The same code
    /// under other globals, or a global rebound since, is not what was
    /// analysed, and the handler is not stepped.
    pub(crate) fn bindings_hold(&self, python: Python<'_>, globals: &Bound<'_, PyAny>) -> bool {
        globals.is(&self.globals) && self.bindings.iter().all(|binding| binding.holds(python))
    }

    /// Whether to step this call.
    pub(crate) fn should_step(&self) -> bool {
        if self.handoffs_in_a_row.load(Ordering::Relaxed) < DEMOTE_AFTER {
            return true;
        }
        let skipped = self.skipped.fetch_add(1, Ordering::Relaxed) + 1;
        if skipped >= REPROBE_EVERY {
            self.skipped.store(0, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// The step ran the handler to the end.
    pub(crate) fn finished(&self) {
        self.handoffs_in_a_row.store(0, Ordering::Relaxed);
    }

    /// The step stopped at a pending awaitable.
    pub(crate) fn handed_off(&self) {
        // Counting stops at the threshold, so the count cannot wrap; racing
        // workers overshoot it by at most one each.
        if self.handoffs_in_a_row.load(Ordering::Relaxed) < DEMOTE_AFTER {
            self.handoffs_in_a_row.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[pyfunction]
fn in_step() -> bool {
    active()
}

struct Helpers {
    prepare: Py<PyAny>,
    ready: Py<PyAny>,
    fail: Py<PyAny>,
    pending: Py<PyAny>,
    continue_handler: Py<PyAny>,
    siphon_awaits_only: Py<PyAny>,
}

/// The Python half, compiled once. A const so the source starts at column
/// zero.
const HELPER_SOURCE: &str = r#"
import builtins
import collections.abc
import contextvars
import dis
import types


async def ready(value):
    return value


async def fail(error):
    raise error


def prepare(frame):
    """The context to step a handler in, or None when one of the values its
    frame starts with (its arguments, defaults included) is not one a step can
    hand the handler: those are not seen by the analysis of its code."""
    for value in frame.f_locals.values():
        if not _is_plain_value(value):
            return None
    return contextvars.copy_context()


class pending:
    """What a siphon awaitable is when the step reached it pending."""

    __slots__ = ("_handoff",)

    def __init__(self, handoff):
        self._handoff = handoff

    def _take(self):
        handoff, self._handoff = self._handoff, None
        return handoff

    def __await__(self):
        # The frame never keeps the hand-off: once the continuation lets go of
        # it, nothing else does, and the future is dropped with it.
        if in_step():
            # Stops the step here; the continuation sends the value back in.
            return (yield self._take())
        # Made in a step, awaited after it: wait for it like any awaitable.
        return (yield from self._take().resume().__await__())


class Continuation(collections.abc.Coroutine):
    """The rest of a handler whose step stopped at a hand-off, run as the
    task's coroutine.

    `yield from` for a coroutine that has already started: the hand-off's
    future first, its outcome sent (or thrown) into the handler, then every
    later suspension of the handler passed through to the task and every
    throw (cancellation, timeout) passed back in. A coroutine object of its
    own rather than an `async def` wrapper, so a cancellation that lands
    before the task ever steps it still reaches the handler. The handler runs
    in the context its step ran in, as a task's coroutine runs in one."""

    __slots__ = ("_coroutine", "_handoff", "_context", "_waiting", "_waited")

    def __init__(self, coroutine, handoff, context):
        self._coroutine = coroutine
        self._handoff = handoff
        self._context = context
        # The hand-off's resumed awaitable, and the future it last yielded.
        self._waiting = None
        self._waited = None

    def _advance(self, method, argument):
        # A StopIteration from the handler ends this coroutine with its value.
        return self._context.run(method, argument)

    def send(self, value):
        handoff = self._handoff
        if handoff is not None:
            self._handoff = None
            try:
                # In the handler's context, as the await would have run there.
                self._waiting = self._context.run(handoff.resume).__await__()
            except BaseException as error:
                return self._advance(self._coroutine.throw, error)
            value = None
        waiting = self._waiting
        if waiting is not None:
            try:
                self._waited = waiting.send(value)
                return self._waited
            except StopIteration as done:
                self._waiting = self._waited = None
                return self._advance(self._coroutine.send, done.value)
            except BaseException as error:
                self._waiting = self._waited = None
                return self._advance(self._coroutine.throw, error)
        return self._advance(self._coroutine.send, value)

    def _let_go(self):
        # A hand-off never resumed drops its future, cancelling the Rust work.
        # A future being waited on is cancelled, as a task cancels the future
        # it waits on (a no-op when the task already did).
        waited = self._waited
        self._handoff = self._waiting = self._waited = None
        cancel = getattr(waited, "cancel", None)
        if cancel is not None:
            cancel()

    def throw(self, error, value=None, traceback=None):
        # The three-argument form, as `generator.throw` takes it.
        if isinstance(error, type):
            if isinstance(value, error):
                error = value
            elif value is None:
                error = error()
            elif isinstance(value, tuple):
                error = error(*value)
            else:
                error = error(value)
        if traceback is not None:
            error = error.with_traceback(traceback)
        self._let_go()
        return self._advance(self._coroutine.throw, error)

    def close(self):
        self._let_go()
        # The handler's cleanup runs in its own context, as its other steps do.
        self._context.run(self._coroutine.close)

    def __await__(self):
        return self

    def __iter__(self):
        return self

    def __next__(self):
        return self.send(None)


def continue_handler(coroutine, handoff, context):
    return Continuation(coroutine, handoff, context)


_UNREADABLE = ("GET_AITER", "GET_ANEXT", "END_ASYNC_FOR")

# Rust namespace types whose methods may be awaited in a step. `tasks` is not
# one: outside a direct step it is asyncio.
_NAMESPACE_TYPES = ("ProxyUtils", "Ipsec")


def _is_siphon_namespace(value, namespaces):
    if id(value) not in namespaces or isinstance(value, types.ModuleType):
        return False
    kind = type(value)
    if kind.__module__ != "builtins" or kind.__name__ == "TasksNamespace":
        return False
    return kind.__name__.endswith("Namespace") or kind.__name__ in _NAMESPACE_TYPES


def _site_namespace(instructions, index, globals, namespaces):
    """The global name of the namespace whose Rust-native method the `await`
    at `instructions[index]` (a GET_AWAITABLE) calls, or None when it awaits
    anything else."""
    if instructions[index].arg != 0 or index < 1:
        return None
    call = index - 1
    if instructions[call].opname not in ("CALL", "CALL_KW"):
        return None
    position = instructions[call].positions
    if position is None or position.lineno is None or position.col_offset is None:
        return None
    start = (position.lineno, position.col_offset)

    def starts_at(instruction):
        where = instruction.positions
        return where is not None and (where.lineno, where.col_offset) == start

    # The callee is the first thing the call evaluates, so it starts where the
    # call does: `LOAD_GLOBAL name`, then `LOAD_ATTR method`.
    for at in range(call - 1, -1, -1):
        if instructions[at].opname == "LOAD_GLOBAL" and starts_at(instructions[at]):
            break
    else:
        return None
    if at + 1 >= call:
        return None
    attribute = instructions[at + 1]
    if attribute.opname != "LOAD_ATTR" or not starts_at(attribute):
        return None
    # Between the method and its call come only the arguments, which start
    # later, and a call's keyword names. Anything else starting here is a
    # further attribute or call on the result (`ns.a.b()`, `ns.a()()`,
    # `ns.a().b()`), and the await is not of the method's result.
    # A name imported into the script (`from siphon import auth`) is called
    # through a plain attribute load and a `PUSH_NULL` rather than as a
    # method: CPython 3.14 takes an imported name for a module.
    first_argument = at + 2
    if first_argument < call and instructions[first_argument].opname == "PUSH_NULL":
        first_argument += 1
    for between in instructions[first_argument:call]:
        if starts_at(between) and between.opname != "LOAD_CONST":
            return None
    name, method = instructions[at].argval, attribute.argval
    if name not in globals or not _is_siphon_namespace(globals[name], namespaces):
        return None
    if not isinstance(getattr(globals[name], method, None), types.BuiltinMethodType):
        return None
    return name


def _code_awaits_siphon_only(code, globals, namespaces):
    """Whether every `await` in `code` and the code nested in it is a direct
    call of a Rust-native method of a siphon namespace."""
    instructions = list(dis.get_instructions(code))
    sites = 0
    yields = 0
    for index, instruction in enumerate(instructions):
        opname = instruction.opname
        if opname in _UNREADABLE:
            return False
        if opname == "YIELD_VALUE":
            yields += 1
        elif opname == "GET_AWAITABLE":
            if _site_namespace(instructions, index, globals, namespaces) is None:
                return False
            sites += 1
    # Every way out of the frame is one of those awaits.
    if yields != sites:
        return False
    return all(
        _code_awaits_siphon_only(constant, globals, namespaces)
        for constant in code.co_consts
        if isinstance(constant, types.CodeType)
    )


# Builtins a stepped handler may call: none of them reaches an event loop or
# runs code of the script's own beyond what it is handed.
_SAFE_BUILTINS = frozenset((
    "abs", "all", "any", "bool", "bytes", "dict", "divmod", "enumerate",
    "float", "frozenset", "getattr", "hasattr", "hash", "int", "isinstance",
    "issubclass", "len", "list", "max", "min", "range", "repr", "reversed",
    "round", "set", "sorted", "str", "sum", "super", "tuple", "type", "zip",
))

_CONSTANT_TYPES = frozenset((type(None), bool, int, float, complex, str, bytes))


def _is_constant(value, depth=4):
    """An immutable value whose every use is C: by exact type, so a subclass
    with methods of its own is not one, and only immutable containers, so
    nothing put in later is missed by the analysis."""
    kind = type(value)
    if kind in _CONSTANT_TYPES:
        return True
    if depth == 0:
        return False
    if kind is tuple or kind is frozenset:
        return all(_is_constant(item, depth - 1) for item in value)
    return False


_HEAP_TYPE = 1 << 9

# type -> whether its instances are plain values (see `_is_plain_value`).
_PLAIN_TYPES = {}


def _is_rust_object_type(kind):
    """A class defined in Rust (a siphon request, reply or call): a heap type
    in `builtins` with no Python function anywhere in its classes."""
    if kind.__module__ != "builtins" or not kind.__flags__ & _HEAP_TYPE:
        return False
    for base in kind.__mro__:
        if base is object:
            continue
        for member in vars(base).values():
            if isinstance(member, (types.FunctionType, classmethod, staticmethod, property)):
                return False
    return True


def _is_plain_value(value):
    """A value a stepped handler may start with: a constant, or an object of
    a Rust class that is not itself callable."""
    if _is_constant(value):
        return True
    kind = type(value)
    known = _PLAIN_TYPES.get(kind)
    if known is None:
        known = _is_rust_object_type(kind) and not callable(value)
        _PLAIN_TYPES[kind] = known
    return known


def _is_rust_namespace_object(value):
    kind = type(value)
    return (
        kind.__module__ == "builtins"
        and kind.__name__ != "TasksNamespace"
        and (kind.__name__.endswith("Namespace") or kind.__name__ in _NAMESPACE_TYPES)
    )


def _is_siphon_wrapper(value, namespaces):
    """One of siphon's own Python namespaces (`proxy`, `b2bua`, `sbi`): held
    by siphon, of a Python class siphon defines, forwarding to a Rust object
    it holds."""
    if id(value) not in namespaces or isinstance(value, types.ModuleType):
        return False
    kind = type(value)
    if id(kind) not in namespaces:
        return False
    return any(type(member) is types.FunctionType for member in vars(kind).values())


def _wrapper_attribute(value, attribute):
    """For `wrapper.attribute`, the (scope, name, held) of the Rust object it
    resolves through: a method of a Rust object the wrapper holds, or a Rust
    namespace it holds. None for anything else (its own Python methods)."""
    held_by = getattr(value, "__dict__", None)
    if held_by is None:
        return None
    try:
        member = getattr(value, attribute)
    except Exception:
        return None
    if isinstance(member, types.BuiltinMethodType):
        owner = member.__self__
        if not _is_rust_object_type(type(owner)):
            return None
    elif _is_rust_namespace_object(member):
        owner = member
    else:
        return None
    for name, held in held_by.items():
        if held is owner:
            return (held_by, name, owner)
    return None


def _exception_class_is_plain(value, namespaces, depth, bindings, seen):
    """An exception class whose Python-defined methods keep to the rules."""
    for base in value.__mro__:
        if base.__module__ == "builtins":
            continue
        for member in vars(base).values():
            if isinstance(member, (classmethod, staticmethod)):
                member = member.__func__
            if isinstance(member, property):
                return False
            if type(member) is types.FunctionType and not _function_is_plain(
                member, namespaces, depth, bindings, seen
            ):
                return False
    return True


def _function_is_plain(value, namespaces, depth, bindings, seen):
    if depth == 0:
        return False
    # Its closure can only be the `__class__` cell `super()` reads, which
    # `_uses_only_known` checks against the code's free variables.
    defaults = (value.__defaults__ or ()) + tuple((value.__kwdefaults__ or {}).values())
    if not all(_is_constant(default) for default in defaults):
        return False
    return _uses_only_known(
        value.__code__, value.__globals__, namespaces, depth - 1, bindings, seen
    )


_UNKNOWABLE = frozenset((
    "IMPORT_NAME", "IMPORT_FROM", "LOAD_NAME", "STORE_GLOBAL", "DELETE_GLOBAL",
    "STORE_NAME", "DELETE_NAME",
))

# Dunder attributes that only name things.
_PLAIN_DUNDERS = frozenset(("__name__", "__qualname__", "__doc__"))

_ATTRIBUTE_OPS = frozenset((
    "LOAD_ATTR", "STORE_ATTR", "DELETE_ATTR", "LOAD_SUPER_ATTR", "LOAD_METHOD",
))

# How many calls deep a handler's own helper functions are read.
_HELPER_DEPTH = 4


def _uses_only_known(code, globals, namespaces, depth, bindings, seen):
    """Whether every global `code` (and the code nested in it) loads is one a
    step can run without an event loop: a siphon namespace or type, a
    constant, an exception class, a builtin from `_SAFE_BUILTINS`, or a plain
    function of the script's that keeps to the same, `depth` deep. Each
    global read is added to `bindings` as (scope, name, value), so a call can
    check that nothing was rebound since."""
    key = (id(code), id(globals))
    if key in seen:
        return True
    seen.add(key)
    # Code that captures variables of an enclosing function reads values the
    # analysis cannot see.
    # (`__class__` is the cell a method's `super()` reads.)
    if any(name != "__class__" for name in code.co_freevars):
        return False
    # Builtins other than the interpreter's own (an `exec` with a doctored
    # `__builtins__`) are not what `_SAFE_BUILTINS` names.
    builtins_scope = globals.get("__builtins__", builtins)
    if builtins_scope is not builtins and builtins_scope is not vars(builtins):
        return False
    builtins_scope = vars(builtins)
    instructions = list(dis.get_instructions(code))
    for index, instruction in enumerate(instructions):
        opname = instruction.opname
        # An import inside the code can bring in anything, and a global
        # written by the code is not the one the analysis read.
        if opname in _UNKNOWABLE:
            return False
        if opname in _ATTRIBUTE_OPS:
            name = instruction.argval
            if (
                isinstance(name, str)
                and name.startswith("__")
                and name.endswith("__")
                and name not in _PLAIN_DUNDERS
                and not (opname == "LOAD_SUPER_ATTR" and name == "__init__")
            ):
                # `function.__globals__`, `object.__class__`, `__dict__`: a
                # way round everything above.
                return False
            continue
        if opname != "LOAD_GLOBAL":
            continue
        name = instruction.argval
        if name in globals:
            value = globals[name]
            from_builtins = False
        elif name in builtins_scope:
            value = builtins_scope[name]
            from_builtins = True
        else:
            return False
        bindings.append((globals, name, value))
        if from_builtins:
            if name in _SAFE_BUILTINS and value is getattr(builtins, name, None):
                continue
            if isinstance(value, type) and issubclass(value, BaseException):
                if _exception_class_is_plain(value, namespaces, depth, bindings, seen):
                    continue
            return False
        if _is_siphon_namespace(value, namespaces) or _is_constant(value):
            continue
        # `proxy.sanity_check(...)`: only an attribute that resolves to Rust.
        if _is_siphon_wrapper(value, namespaces):
            following = instructions[index + 1] if index + 1 < len(instructions) else None
            if following is None or following.opname != "LOAD_ATTR":
                return False
            through = _wrapper_attribute(value, following.argval)
            if through is None:
                return False
            bindings.append(through)
            continue
        # A siphon type (`SipUri`, `Transform`): Rust-native, held by siphon.
        if (
            isinstance(value, type)
            and value.__module__ == "builtins"
            and id(value) in namespaces
        ):
            continue
        if isinstance(value, type) and issubclass(value, BaseException):
            if _exception_class_is_plain(value, namespaces, depth, bindings, seen):
                continue
            return False
        # Its get/set/reset are C and never reach the loop; the step and the
        # continuation both run the handler in its own copied context.
        if type(value) is contextvars.ContextVar:
            continue
        if type(value) is types.FunctionType:
            if _function_is_plain(value, namespaces, depth, bindings, seen):
                continue
            return False
        return False
    return all(
        _uses_only_known(constant, globals, namespaces, depth, bindings, seen)
        for constant in code.co_consts
        if isinstance(constant, types.CodeType)
    )


def siphon_awaits_only(code, globals, siphon):
    """The globals `code` reads, as (scope, name, value), when every `await` in
    it is a direct call of a Rust-native siphon method and everything it reads
    is something a step can run (see `_uses_only_known`); None otherwise."""
    namespaces = {id(value) for value in vars(siphon).values()}
    if not _code_awaits_siphon_only(code, globals, namespaces):
        return None
    bindings = []
    if not _uses_only_known(code, globals, namespaces, _HELPER_DEPTH, bindings, set()):
        return None
    return bindings
"#;

fn helpers(python: Python<'_>) -> PyResult<&'static Helpers> {
    static HELPERS: OnceLock<Helpers> = OnceLock::new();
    if let Some(helpers) = HELPERS.get() {
        return Ok(helpers);
    }
    let source = CString::new(HELPER_SOURCE)
        .map_err(|error| PyRuntimeError::new_err(format!("inline step helper source: {error}")))?;
    let file_name = CString::new("_siphon_inline_step.py")
        .map_err(|error| PyRuntimeError::new_err(format!("inline step helper file: {error}")))?;
    let module_name = CString::new("_siphon_inline_step")
        .map_err(|error| PyRuntimeError::new_err(format!("inline step helper module: {error}")))?;
    let module = pyo3::types::PyModule::from_code(python, &source, &file_name, &module_name)?;
    module.add_function(wrap_pyfunction!(in_step, &module)?)?;
    let built = Helpers {
        prepare: module.getattr("prepare")?.unbind(),
        ready: module.getattr("ready")?.unbind(),
        fail: module.getattr("fail")?.unbind(),
        pending: module.getattr("pending")?.unbind(),
        continue_handler: module.getattr("continue_handler")?.unbind(),
        siphon_awaits_only: module.getattr("siphon_awaits_only")?.unbind(),
    };
    // A racing first call built its own; either is fine, the loser's drops.
    let _ = HELPERS.set(built);
    HELPERS
        .get()
        .ok_or_else(|| PyRuntimeError::new_err("inline step helpers missing"))
}

#[cfg(test)]
#[path = "inline_step_tests.rs"]
mod tests;
