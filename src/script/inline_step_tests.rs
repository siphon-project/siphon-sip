//! Stepping awaiting handlers inline: which handlers qualify, what a ready and
//! a pending siphon awaitable do in a step, and that a hand-off resumes,
//! fails, cancels and drops like the task it replaces.

use std::cell::RefCell;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyModule;

use super::StepRecord;
use crate::script::inline_dispatch::{step_coroutine, verdict_name, Stepped};

thread_local! {
    /// The module the analysis reads as `siphon` on this test thread.
    pub(super) static SIPHON_FOR_TEST: RefCell<Option<Py<PyAny>>> = const { RefCell::new(None) };
}

/// Clears this thread's `siphon` module when the test ends, pass or fail.
struct SiphonForTest;

impl Drop for SiphonForTest {
    fn drop(&mut self) {
        SIPHON_FOR_TEST.with(|slot| slot.borrow_mut().take());
    }
}

/// Counts how often its future was dropped, finished or not.
struct DropCount(Arc<AtomicUsize>);

impl Drop for DropCount {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Held by the stop-the-world scenario while the collector runs.
static PROBE_LOCK: Mutex<()> = Mutex::new(());

/// Set by a `locked` future just before it waits for [`PROBE_LOCK`].
static PROBE_WAITING: AtomicBool = AtomicBool::new(false);

/// An extension crate's namespace, declared `module = "siphon"` as the
/// shipped extensions do. Extensions may build their awaitables with
/// `future_into_py`, which needs a running loop, so they are never stepped.
#[pyclass(frozen, module = "siphon", name = "ExtensionNamespace")]
struct Extension;

#[pymethods]
impl Extension {
    fn now<'py>(&self, python: Python<'py>, value: i64) -> PyResult<Bound<'py, PyAny>> {
        crate::script::blocking::awaitable(python, async move { Ok(value) })
    }
}

/// A Rust-native namespace whose methods are siphon awaitables with futures
/// the tests control, standing in for `auth`, `registrar` and the rest.
#[pyclass(frozen, name = "ProbeNamespace")]
struct Probe {
    /// How many times a `later` future started running.
    starts: Arc<AtomicUsize>,
    /// How many `later` futures were dropped.
    drops: Arc<AtomicUsize>,
    /// What the handler recorded with `mark`.
    marks: Arc<std::sync::Mutex<Vec<String>>>,
}

#[pymethods]
impl Probe {
    /// A plain (not awaitable) siphon call: records `label`.
    fn mark(&self, label: String) {
        if let Ok(mut marks) = self.marks.lock() {
            marks.push(label);
        }
    }

    /// Ready on its first poll.
    fn now<'py>(&self, python: Python<'py>, value: i64) -> PyResult<Bound<'py, PyAny>> {
        crate::script::awaitable(python, async move { Ok(value) })
    }

    /// Pending for `millis`, then `value`.
    fn later<'py>(
        &self,
        python: Python<'py>,
        value: i64,
        millis: u64,
    ) -> PyResult<Bound<'py, PyAny>> {
        let starts = Arc::clone(&self.starts);
        let drops = DropCount(Arc::clone(&self.drops));
        crate::script::awaitable(python, async move {
            let _drops = drops;
            starts.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(millis)).await;
            Ok(value)
        })
    }

    /// Fails on its first poll.
    fn broken<'py>(&self, python: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        crate::script::awaitable(python, async {
            Err::<i64, _>(PyValueError::new_err("probe broke"))
        })
    }

    /// Ready once it has the probe lock.
    fn locked<'py>(&self, python: Python<'py>, value: i64) -> PyResult<Bound<'py, PyAny>> {
        crate::script::awaitable(python, async move {
            PROBE_WAITING.store(true, Ordering::SeqCst);
            let _held = PROBE_LOCK
                .lock()
                .map_err(|_| PyValueError::new_err("poisoned"))?;
            Ok(value)
        })
    }
}

/// What a test needs: the handler module, the probe and its counters.
struct Harness {
    module: Py<PyModule>,
    starts: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
    marks: Arc<std::sync::Mutex<Vec<String>>>,
    _siphon: SiphonForTest,
}

impl Harness {
    fn marks(&self) -> Vec<String> {
        self.marks.lock().unwrap().clone()
    }
}

/// Load `source` (which defines `handler`) as a script whose global `probe`
/// is a siphon namespace. A fresh module name per call, so every test gets
/// code objects, and so verdicts, of its own.
fn harness(python: Python<'_>, source: &str) -> Harness {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let index = NEXT.fetch_add(1, Ordering::Relaxed);
    let starts = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    let marks = Arc::new(std::sync::Mutex::new(Vec::new()));
    let probe = Py::new(
        python,
        Probe {
            starts: Arc::clone(&starts),
            drops: Arc::clone(&drops),
            marks: Arc::clone(&marks),
        },
    )
    .unwrap();

    let siphon = PyModule::new(python, "siphon").unwrap();
    siphon.setattr("probe", probe.bind(python)).unwrap();
    // A Python namespace, like the `_inner` forwarders: not Rust-native.
    let stub_source = CString::new(
        "class Stub:\n    async def now(self, value):\n        return value\nstub = Stub()\n",
    )
    .unwrap();
    let stub = PyModule::from_code(
        python,
        &stub_source,
        &CString::new(format!("step_stub_{index}.py")).unwrap(),
        &CString::new(format!("step_stub_{index}")).unwrap(),
    )
    .unwrap()
    .getattr("stub")
    .unwrap();
    siphon.setattr("stub", &stub).unwrap();
    // A module (with a Rust-native function of the right name) held by siphon.
    let held_module = PyModule::new(python, "siphon_held_module").unwrap();
    held_module
        .setattr(
            "now",
            python.import("builtins").unwrap().getattr("len").unwrap(),
        )
        .unwrap();
    siphon.setattr("siphon_held_module", &held_module).unwrap();
    // A builtin container: Rust-native methods, but not a namespace.
    let jobs = pyo3::types::PyDict::new(python);
    siphon.setattr("jobs", &jobs).unwrap();
    let extension = Py::new(python, Extension).unwrap();
    siphon.setattr("extension", extension.bind(python)).unwrap();
    // A Python namespace of siphon's own, like `proxy`: decorators in Python,
    // everything else forwarded to the Rust object in `_utils`.
    let wrapper_source = CString::new(
        "class Wrapper:\n    def on_request(self, function):\n        return function\n    def __getattr__(self, name):\n        return getattr(self.__dict__['_utils'], name)\nwrapper = Wrapper()\n",
    )
    .unwrap();
    let wrapper_module = PyModule::from_code(
        python,
        &wrapper_source,
        &CString::new(format!("step_wrapper_{index}.py")).unwrap(),
        &CString::new(format!("step_wrapper_{index}")).unwrap(),
    )
    .unwrap();
    let wrapper = wrapper_module.getattr("wrapper").unwrap();
    wrapper.setattr("_utils", probe.bind(python)).unwrap();
    siphon.setattr("wrapper", &wrapper).unwrap();
    siphon
        .setattr("Wrapper", wrapper_module.getattr("Wrapper").unwrap())
        .unwrap();
    SIPHON_FOR_TEST.with(|slot| *slot.borrow_mut() = Some(siphon.clone().into_any().unbind()));

    let module = PyModule::from_code(
        python,
        &CString::new(source).unwrap(),
        &CString::new(format!("step_probe_{index}.py")).unwrap(),
        &CString::new(format!("step_probe_{index}")).unwrap(),
    )
    .unwrap();
    module.setattr("probe", probe.bind(python)).unwrap();
    module.setattr("stub", &stub).unwrap();
    module.setattr("siphon", &siphon).unwrap();
    module.setattr("siphon_held_module", &held_module).unwrap();
    module.setattr("jobs", &jobs).unwrap();
    module.setattr("extension", extension.bind(python)).unwrap();
    module.setattr("wrapper", &wrapper).unwrap();
    // A Rust-native namespace that is not one of siphon's.
    let foreign = Py::new(
        python,
        Probe {
            starts: Arc::new(AtomicUsize::new(0)),
            drops: Arc::new(AtomicUsize::new(0)),
            marks: Arc::new(std::sync::Mutex::new(Vec::new())),
        },
    )
    .unwrap();
    module.setattr("foreign", foreign.bind(python)).unwrap();
    Harness {
        module: module.unbind(),
        starts,
        drops,
        marks,
        _siphon: SiphonForTest,
    }
}

/// A fresh coroutine of the harness's `handler`.
fn handler_coroutine<'py>(python: Python<'py>, harness: &Harness) -> Bound<'py, PyAny> {
    harness
        .module
        .bind(python)
        .getattr("handler")
        .unwrap()
        .call0()
        .unwrap()
}

/// The verdict for `source`'s `handler`.
fn verdict(source: &str) -> &'static str {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(python, source);
        let coroutine = handler_coroutine(python, &harness);
        let verdict = verdict_name(python, &coroutine);
        let _ = coroutine.call_method0("close");
        verdict
    })
}

/// Run `continuation` to its end on a fresh asyncio loop on this thread, as a
/// driver would, with an optional timeout.
fn drive<'py>(
    python: Python<'py>,
    continuation: &Bound<'py, PyAny>,
    timeout: Option<f64>,
) -> PyResult<Bound<'py, PyAny>> {
    driver(python)?
        .getattr("drive")?
        .call1((continuation, timeout))
}

/// The driving helpers, compiled once per call (cheap, and keeps tests apart).
fn driver(python: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    PyModule::from_code(
        python,
        &CString::new(
            "import asyncio\n\
             def drive(continuation, timeout):\n\
             \x20   async def main():\n\
             \x20       if timeout is None:\n\
             \x20           return await continuation\n\
             \x20       return await asyncio.wait_for(continuation, timeout)\n\
             \x20   loop = asyncio.new_event_loop()\n\
             \x20   try:\n\
             \x20       return loop.run_until_complete(main())\n\
             \x20   finally:\n\
             \x20       loop.close()\n\
             def cancel_before_start(continuation):\n\
             \x20   async def main():\n\
             \x20       task = asyncio.ensure_future(continuation)\n\
             \x20       task.cancel()\n\
             \x20       try:\n\
             \x20           await task\n\
             \x20       except asyncio.CancelledError:\n\
             \x20           return 'cancelled'\n\
             \x20       return 'finished'\n\
             \x20   loop = asyncio.new_event_loop()\n\
             \x20   try:\n\
             \x20       return loop.run_until_complete(main())\n\
             \x20   finally:\n\
             \x20       loop.close()\n",
        )
        .unwrap(),
        &CString::new("step_driver.py").unwrap(),
        &CString::new("step_driver").unwrap(),
    )
}

/// Step `harness`'s handler once, in the runtime the awaitables run on.
fn step<'py>(python: Python<'py>, harness: &Harness) -> PyResult<Stepped<'py>> {
    let _runtime = pyo3_async_runtimes::tokio::get_runtime().enter();
    let coroutine = handler_coroutine(python, harness);
    step_coroutine(python, &coroutine)
}

/// Step `harness`'s handler and expect it to hand off: the continuation a
/// step builds, not the coroutine sent on whole to the driver.
fn handed_off<'py>(python: Python<'py>, harness: &Harness) -> Bound<'py, PyAny> {
    match step(python, harness).unwrap() {
        Stepped::Continue(continuation) => {
            assert_eq!(
                continuation.get_type().name().unwrap().to_string(),
                "Continuation",
                "the handler was stepped and handed off, not sent on whole"
            );
            continuation
        }
        Stepped::Finished(_) => panic!("a pending awaitable must hand off"),
    }
}

/// Wait up to two seconds for `counter` to reach `expected`.
fn eventually(counter: &AtomicUsize, expected: usize) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if counter.load(Ordering::SeqCst) == expected {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    counter.load(Ordering::SeqCst) == expected
}

// ---------------------------------------------------------------------------
// Which handlers are stepped
// ---------------------------------------------------------------------------

/// The handler shape this exists for, the default script's REGISTER branch.
#[test]
fn a_handler_awaiting_only_siphon_calls_is_stepped() {
    // As a script writes it: names imported from siphon, which CPython 3.14
    // calls through `LOAD_ATTR` + `PUSH_NULL` rather than as a method. The
    // import never runs, only its effect on the compiled calls is wanted.
    assert_eq!(
        verdict(
            "if False:\n\
             \x20   from siphon import probe, wrapper\n\
             DOMAIN = 'example.com'\n\
             async def handler():\n\
             \x20   if not wrapper.mark('checked'):\n\
             \x20       pass\n\
             \x20   if not await probe.now(1):\n\
             \x20       return\n\
             \x20   return await probe.later(2, millis=0)\n"
        ),
        "step"
    );
    assert_eq!(
        verdict(
            "DOMAIN = 'example.com'\n\
             async def handler():\n\
             \x20   if not await probe.now(1):\n\
             \x20       return\n\
             \x20   return await probe.later(\n\
             \x20       2,\n\
             \x20       millis=0,\n\
             \x20   )\n"
        ),
        "step"
    );
}

/// No await at all is still the plain inline path.
/// What a stepped handler may still read: immutable constants, its own
/// exception classes and plain helpers, a context variable.
#[test]
fn constants_exceptions_and_plain_helpers_keep_a_handler_stepped() {
    let source = concat!(
        "import contextvars\n",
        "ALLOWED = ('INVITE', 'REGISTER')\n",
        "LIMITS = frozenset((1, 2))\n",
        "marker = contextvars.ContextVar('marker')\n",
        "class Rejected(Exception):\n",
        "    def __init__(self, code):\n",
        "        super().__init__(str(code))\n",
        "        self.code = code\n",
        "def pick(value, default=0):\n",
        "    return value if value in ALLOWED else default\n",
        "async def handler():\n",
        "    marker.set(pick('INVITE'))\n",
        "    if len(LIMITS) != 2:\n",
        "        raise Rejected(500)\n",
        "    return await probe.now(1)\n",
    );
    assert_eq!(verdict(source), "step");
}

/// The default script's REGISTER branch, with `proxy` the Python namespace it
/// is in a running node: its Rust calls through the namespace keep the
/// handler stepped, and replacing what the namespace forwards to stops it.
#[test]
fn rust_calls_through_siphons_python_namespace_keep_a_handler_stepped() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    wrapper.mark('checked')\n    return await probe.later(1, 10000)\n",
        );
        handed_off(python, &harness).call_method0("close").unwrap();
        assert_eq!(harness.marks(), vec!["checked"]);
        let module = harness.module.bind(python);
        module
            .getattr("wrapper")
            .unwrap()
            .setattr("_utils", module.getattr("foreign").unwrap())
            .unwrap();
        let coroutine = handler_coroutine(python, &harness);
        let _runtime = pyo3_async_runtimes::tokio::get_runtime().enter();
        match step_coroutine(python, &coroutine).unwrap() {
            Stepped::Continue(same) => assert!(same.is(&coroutine), "goes on whole"),
            Stepped::Finished(_) => panic!("stepped through a replaced forward"),
        }
        let _ = coroutine.call_method0("close");
    });
}

#[test]
fn a_handler_without_an_await_stays_inline() {
    assert_eq!(verdict("async def handler():\n    return 1\n"), "inline");
}

/// Every shape that could suspend on something step mode cannot answer goes
/// to the driver from the start. The dangerous direction is a false "step":
/// on the worker there is no event loop, so anything that needs one raises
/// inside the script.
#[test]
fn anything_else_that_awaits_goes_to_the_driver() {
    let cases = [
        (
            "an asyncio await beside a siphon one",
            "import asyncio\nasync def handler():\n    await probe.now(1)\n    await asyncio.sleep(0)\n",
        ),
        (
            "a siphon awaitable held in a local first",
            "async def handler():\n    pending = probe.now(1)\n    return await pending\n",
        ),
        (
            "a script coroutine",
            "async def helper():\n    return 1\nasync def handler():\n    return await helper()\n",
        ),
        (
            "a Python-level namespace method",
            "async def handler():\n    return await stub.now(1)\n",
        ),
        (
            "a Rust-native object that is not siphon's",
            "async def handler():\n    return await foreign.now(1)\n",
        ),
        (
            "a function of a module that siphon happens to hold",
            "async def handler():\n    return await siphon_held_module.now(1)\n",
        ),
        (
            "asyncio.current_task beside a siphon await",
            "import asyncio\nasync def handler():\n    asyncio.current_task()\n    return await probe.now(1)\n",
        ),
        (
            "a sync helper that starts a task",
            "import asyncio\nasync def work():\n    pass\ndef spawn():\n    asyncio.create_task(work())\nasync def handler():\n    spawn()\n    return await probe.now(1)\n",
        ),
        (
            "a helper of a helper that asks for the loop",
            "import asyncio\ndef inner():\n    return asyncio.get_running_loop()\ndef outer():\n    return inner()\nasync def handler():\n    outer()\n    return await probe.now(1)\n",
        ),
        (
            "a call of the awaitable's result",
            "async def handler():\n    return await probe.now(1)()\n",
        ),
        (
            "a method of the awaitable's result",
            "async def handler():\n    return await probe.now(1).send(None)\n",
        ),
        (
            "a builtin container that siphon holds",
            "async def handler():\n    return await jobs.get('run')()\n",
        ),
        (
            "a namespace read through the module",
            "async def handler():\n    return await siphon.probe.now(1)\n",
        ),
        (
            "async with",
            "class Context:\n    async def __aenter__(self):\n        return self\n    async def __aexit__(self, *rest):\n        return False\nasync def handler():\n    async with Context():\n        return await probe.now(1)\n",
        ),
        (
            "async for",
            "async def numbers():\n    yield 1\nasync def handler():\n    async for number in numbers():\n        await probe.now(number)\n",
        ),
        (
            "a task started beside a siphon await",
            "import asyncio\nasync def work():\n    pass\nasync def handler():\n    await probe.now(1)\n    asyncio.create_task(work())\n",
        ),
        (
            "an asyncio await in a nested coroutine",
            "import asyncio\nasync def handler():\n    async def inner():\n        await asyncio.sleep(0)\n    await probe.now(1)\n    return inner\n",
        ),
        (
            "a list held in a global, which can change after the verdict",
            "callbacks = []\nasync def handler():\n    callbacks[0]()\n    return await probe.now(1)\n",
        ),
        (
            "a dict held in a global",
            "table = {'a': 1}\nasync def handler():\n    return await probe.now(table['a'])\n",
        ),
        (
            "a subclass of a constant type with methods of its own",
            "import asyncio\nclass Number(int):\n    def __bool__(self):\n        return bool(asyncio.get_running_loop())\nflag = Number(1)\nasync def handler():\n    if flag:\n        pass\n    return await probe.now(1)\n",
        ),
        (
            "an exception class whose constructor reaches asyncio",
            "import asyncio\nclass Failure(Exception):\n    def __init__(self):\n        asyncio.get_running_loop()\nasync def handler():\n    error = Failure()\n    return await probe.now(1)\n",
        ),
        (
            "a global written by the handler",
            "async def handler():\n    global probe\n    probe = foreign\n    return await probe.now(1)\n",
        ),
        (
            "a dunder attribute of a helper",
            "def safe():\n    pass\nasync def handler():\n    safe.__globals__['probe'].now(1)\n    return await probe.now(1)\n",
        ),
        (
            "a handler that captures a variable",
            "import asyncio\ndef make(callback):\n    async def handler():\n        callback()\n        return await probe.now(1)\n    return handler\nhandler = make(asyncio.get_running_loop)\n",
        ),
        (
            "one code under two globals",
            "import asyncio\nimport types\ndef safe():\n    return 1\ndef template():\n    return callback()\nfirst = types.FunctionType(template.__code__, {'callback': safe, '__builtins__': __builtins__})\nsecond = types.FunctionType(template.__code__, {'callback': asyncio.get_running_loop, '__builtins__': __builtins__})\nasync def handler():\n    first()\n    second()\n    return await probe.now(1)\n",
        ),
        (
            "a Python method of siphon's own namespace",
            "async def handler():\n    wrapper.on_request(len)\n    return await probe.now(1)\n",
        ),
        (
            "siphon's own Python namespace passed on as a value",
            "def use(namespace):\n    return namespace\nasync def handler():\n    use(wrapper)\n    return await probe.now(1)\n",
        ),
        (
            "an extension crate's namespace",
            "async def handler():\n    return await extension.now(1)\n",
        ),
        (
            "a function imported from asyncio",
            "from asyncio import current_task\nasync def handler():\n    current_task()\n    return await probe.now(1)\n",
        ),
        (
            "a bound method held in a global",
            "class Box:\n    def run(self):\n        return 1\nrun = Box().run\nasync def handler():\n    run()\n    return await probe.now(1)\n",
        ),
        (
            "a partial held in a global",
            "import asyncio\nimport functools\nspawn = functools.partial(asyncio.ensure_future, None)\nasync def handler():\n    spawn()\n    return await probe.now(1)\n",
        ),
        (
            "an object of the script's held in a global",
            "class Box:\n    pass\nbox = Box()\nasync def handler():\n    box.anything()\n    return await probe.now(1)\n",
        ),
        (
            "an import inside a helper",
            "def helper():\n    import asyncio\n    return asyncio.get_running_loop()\nasync def handler():\n    helper()\n    return await probe.now(1)\n",
        ),
        (
            "a helper with a closure",
            "def make():\n    import asyncio\n    def inner():\n        return asyncio.get_running_loop()\n    return inner\nhelper = make()\nasync def handler():\n    helper()\n    return await probe.now(1)\n",
        ),
    ];
    for (label, source) in cases {
        assert_eq!(verdict(source), "driver", "{label}");
        // And as a script writes it, with the names imported from siphon.
        let imported = format!(
            "if False:\n    from siphon import probe, stub, foreign, jobs, extension, wrapper, siphon_held_module\n{source}"
        );
        assert_eq!(verdict(&imported), "driver", "{label}, imported");
    }
}

// ---------------------------------------------------------------------------
// What a step does
// ---------------------------------------------------------------------------

/// Awaitables that are ready answer in the step: the handler runs to its end
/// here, with no hand-off and no task.
#[test]
fn ready_awaitables_run_the_handler_to_its_end_in_the_step() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    first = await probe.now(20)\n    second = await probe.now(22)\n    return first + second\n",
        );
        match step(python, &harness).unwrap() {
            Stepped::Finished(value) => assert_eq!(value.extract::<i64>(python).unwrap(), 42),
            Stepped::Continue(_) => panic!("ready awaitables must not hand off"),
        }
    });
}

/// A pending awaitable stops the step; the continuation finishes the handler
/// on a loop, from the same future, which started once.
#[test]
fn a_pending_awaitable_hands_off_and_the_continuation_finishes_it() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    first = await probe.now(1)\n    second = await probe.later(2, 20)\n    third = await probe.now(3)\n    return first + second + third\n",
        );
        let continuation = handed_off(python, &harness);
        assert_eq!(
            harness.starts.load(Ordering::SeqCst),
            1,
            "polled in the step"
        );
        let value = drive(python, &continuation, None).unwrap();
        assert_eq!(value.extract::<i64>().unwrap(), 6);
        assert_eq!(
            harness.starts.load(Ordering::SeqCst),
            1,
            "the hand-off resumed the future the step polled, it did not start a second"
        );
    });
}

/// A failing awaitable raises at its `await`, where the handler can catch it,
/// in the step and after a hand-off alike.
#[test]
fn a_failing_awaitable_raises_at_its_await() {
    Python::initialize();
    Python::attach(|python| {
        let caught = harness(
            python,
            "async def handler():\n    try:\n        await probe.broken()\n    except ValueError as error:\n        return str(error)\n",
        );
        match step(python, &caught).unwrap() {
            Stepped::Finished(value) => {
                assert_eq!(value.extract::<String>(python).unwrap(), "probe broke")
            }
            Stepped::Continue(_) => panic!("a failed future is ready"),
        }

        let uncaught = harness(python, "async def handler():\n    await probe.broken()\n");
        let error = match step(python, &uncaught) {
            Err(error) => error,
            Ok(_) => panic!("an uncaught failure must propagate"),
        };
        assert!(error.to_string().contains("probe broke"), "{error}");
    });
}

/// A continuation that times out is cancelled into the handler, which sees
/// `CancelledError` at its await and runs its `finally`, and the Rust future
/// is dropped: nothing is left pending.
#[test]
fn a_timed_out_continuation_cancels_the_handler_and_its_future() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    try:\n        return await probe.later(1, 10000)\n    finally:\n        probe.mark('cleaned')\n",
        );
        let continuation = handed_off(python, &harness);
        let error = drive(python, &continuation, Some(0.05)).unwrap_err();
        assert!(
            error.is_instance_of::<pyo3::exceptions::PyTimeoutError>(python),
            "{error}"
        );
        assert_eq!(
            harness.marks(),
            vec!["cleaned"],
            "the handler's finally ran"
        );
        python.detach(|| {
            assert!(
                eventually(&harness.drops, 1),
                "the cancelled future must be dropped"
            )
        });
    });
}

/// A continuation cancelled before its task ever stepped it still delivers
/// the cancellation to the handler, at the await it stopped on.
#[test]
fn a_cancellation_before_the_continuation_starts_reaches_the_handler() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    try:\n        return await probe.later(1, 10000)\n    except BaseException as error:\n        probe.mark(type(error).__name__)\n        raise\n",
        );
        let continuation = handed_off(python, &harness);
        let outcome = driver(python)
            .unwrap()
            .getattr("cancel_before_start")
            .unwrap()
            .call1((&continuation,))
            .unwrap();
        assert_eq!(outcome.extract::<String>().unwrap(), "cancelled");
        assert_eq!(
            harness.marks(),
            vec!["CancelledError"],
            "the handler saw the cancellation at its await"
        );
        python.detach(|| {
            assert!(
                eventually(&harness.drops, 1),
                "the never-resumed future is dropped"
            )
        });
    });
}

/// A context variable set before a hand-off is the handler's across it: its
/// token resets after it, and the worker that stepped the handler never sees
/// the value.
#[test]
fn context_variables_stay_with_the_handler_across_a_hand_off() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "import contextvars\nmarker = contextvars.ContextVar('marker', default='unset')\nasync def handler():\n    token = marker.set('handler')\n    await probe.later(1, 10)\n    inside = marker.get()\n    marker.reset(token)\n    return inside\n",
        );
        let continuation = handed_off(python, &harness);
        let marker = harness.module.bind(python).getattr("marker").unwrap();
        assert_eq!(
            marker
                .call_method0("get")
                .unwrap()
                .extract::<String>()
                .unwrap(),
            "unset",
            "the step's set stayed in the handler's context, not the worker's"
        );
        let inside = drive(python, &continuation, None).unwrap();
        assert_eq!(inside.extract::<String>().unwrap(), "handler");
    });
}

/// A verdict is read against the namespaces the handler's globals named.
/// Rebound since, the handler is not stepped.
#[test]
fn a_rebound_namespace_is_not_stepped() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    return await probe.later(1, 10000)\n",
        );
        match step(python, &harness).unwrap() {
            Stepped::Continue(continuation) => continuation.call_method0("close").unwrap(),
            Stepped::Finished(_) => panic!("always pending"),
        };
        assert_eq!(harness.starts.load(Ordering::SeqCst), 1);
        let module = harness.module.bind(python);
        module
            .setattr("probe", module.getattr("foreign").unwrap())
            .unwrap();
        let coroutine = handler_coroutine(python, &harness);
        let _runtime = pyo3_async_runtimes::tokio::get_runtime().enter();
        match step_coroutine(python, &coroutine).unwrap() {
            Stepped::Continue(same) => assert!(same.is(&coroutine), "goes on whole"),
            Stepped::Finished(_) => panic!("stepped against a rebound namespace"),
        }
        let _ = coroutine.call_method0("close");
        assert_eq!(harness.starts.load(Ordering::SeqCst), 1, "not polled");
    });
}

/// A plain helper the verdict read through is a binding too: rebound to one
/// that reaches the loop, the handler is not stepped.
#[test]
fn a_rebound_helper_is_not_stepped() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "import asyncio\ndef tag():\n    return 1\ndef loop_tag():\n    return asyncio.get_running_loop()\nasync def handler():\n    tag()\n    return await probe.later(1, 10000)\n",
        );
        handed_off(python, &harness).call_method0("close").unwrap();
        assert_eq!(harness.starts.load(Ordering::SeqCst), 1);
        let module = harness.module.bind(python);
        module
            .setattr("tag", module.getattr("loop_tag").unwrap())
            .unwrap();
        let coroutine = handler_coroutine(python, &harness);
        let _runtime = pyo3_async_runtimes::tokio::get_runtime().enter();
        match step_coroutine(python, &coroutine).unwrap() {
            Stepped::Continue(same) => assert!(same.is(&coroutine), "goes on whole"),
            Stepped::Finished(_) => panic!("stepped through a rebound helper"),
        }
        let _ = coroutine.call_method0("close");
        assert_eq!(harness.starts.load(Ordering::SeqCst), 1, "not polled");
    });
}

/// Closing a handed-off continuation runs the handler's `finally` in the
/// handler's context, so a context variable token set before the hand-off
/// resets cleanly and the worker's context never sees the value.
#[test]
fn closing_a_continuation_unwinds_the_handler_in_its_own_context() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "import contextvars\nmarker = contextvars.ContextVar('marker', default='unset')\nasync def handler():\n    token = marker.set('handler')\n    try:\n        return await probe.later(1, 10000)\n    finally:\n        marker.reset(token)\n        probe.mark('reset')\n",
        );
        let continuation = handed_off(python, &harness);
        continuation.call_method0("close").unwrap();
        let module = harness.module.bind(python);
        assert_eq!(harness.marks(), vec!["reset"]);
        assert_eq!(
            module
                .getattr("marker")
                .unwrap()
                .call_method0("get")
                .unwrap()
                .extract::<String>()
                .unwrap(),
            "unset"
        );
        python.detach(|| assert!(eventually(&harness.drops, 1), "future dropped"));
    });
}

/// A default the handler starts with is not in its code: a callable one
/// sends that call to a driver, whole and unpolled.
#[test]
fn a_handler_starting_with_a_callable_goes_on_whole() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "import asyncio\nasync def handler(callback=asyncio.get_running_loop):\n    callback()\n    return await probe.later(1, 10000)\n",
        );
        let coroutine = handler_coroutine(python, &harness);
        let _runtime = pyo3_async_runtimes::tokio::get_runtime().enter();
        match step_coroutine(python, &coroutine).unwrap() {
            Stepped::Continue(same) => assert!(same.is(&coroutine), "goes on whole"),
            Stepped::Finished(_) => panic!("stepped with a callable default"),
        }
        let _ = coroutine.call_method0("close");
        assert_eq!(harness.starts.load(Ordering::SeqCst), 0, "not polled");
    });
}

/// Closing a continuation whose hand-off is already being waited on cancels
/// that wait, so the Rust work stops with the handler.
#[test]
fn closing_a_resumed_continuation_cancels_its_wait() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    try:\n        return await probe.later(1, 10000)\n    finally:\n        probe.mark('cleaned')\n",
        );
        let continuation = handed_off(python, &harness);
        let close_after_first_send = PyModule::from_code(
            python,
            &CString::new(
                "import asyncio\n\
                 def run(continuation):\n\
                 \x20   async def main():\n\
                 \x20       waited = continuation.send(None)\n\
                 \x20       continuation.close()\n\
                 \x20       return waited.cancelled()\n\
                 \x20   loop = asyncio.new_event_loop()\n\
                 \x20   try:\n\
                 \x20       return loop.run_until_complete(main())\n\
                 \x20   finally:\n\
                 \x20       loop.close()\n",
            )
            .unwrap(),
            &CString::new("step_close_resumed.py").unwrap(),
            &CString::new("step_close_resumed").unwrap(),
        )
        .unwrap();
        let cancelled = close_after_first_send
            .getattr("run")
            .unwrap()
            .call1((&continuation,))
            .unwrap();
        assert!(
            cancelled.extract::<bool>().unwrap(),
            "the wait was cancelled"
        );
        assert_eq!(harness.marks(), vec!["cleaned"]);
        python.detach(|| assert!(eventually(&harness.drops, 1), "future dropped"));
    });
}

/// `throw` takes the three-argument form a generator's does.
#[test]
fn a_continuation_takes_a_thrown_type_and_value() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    try:\n        return await probe.later(1, 10000)\n    except ValueError as error:\n        return str(error)\n",
        );
        let continuation = handed_off(python, &harness);
        let error = continuation
            .call_method1("throw", (python.get_type::<PyValueError>(), "message"))
            .unwrap_err();
        assert!(error.is_instance_of::<pyo3::exceptions::PyStopIteration>(python));
        let value = error.value(python).getattr("value").unwrap();
        assert_eq!(value.extract::<String>().unwrap(), "message");
    });
}

/// A hand-off that is never resumed (the caller shut down, say) drops the
/// future with it.
#[test]
fn a_hand_off_never_resumed_drops_its_future() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    return await probe.later(1, 10000)\n",
        );
        let continuation = handed_off(python, &harness);
        continuation.call_method0("close").unwrap();
        drop(continuation);
        python
            .import("gc")
            .unwrap()
            .call_method0("collect")
            .unwrap();
        python.detach(|| {
            assert!(
                eventually(&harness.drops, 1),
                "dropping the hand-off must drop the future"
            )
        });
    });
}

/// Without the runtime the awaitables run on, nothing is stepped: the
/// coroutine goes on untouched, as before.
#[test]
fn without_a_runtime_the_coroutine_goes_on_whole() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    return await probe.now(1)\n",
        );
        let coroutine = handler_coroutine(python, &harness);
        match step_coroutine(python, &coroutine).unwrap() {
            Stepped::Continue(same) => assert!(same.is(&coroutine)),
            Stepped::Finished(_) => panic!("stepped with no runtime to poll in"),
        }
        let _ = coroutine.call_method0("close");
    });
}

// ---------------------------------------------------------------------------
// Demotion
// ---------------------------------------------------------------------------

/// A run of hand-offs stops the stepping, a finish restarts it, and a demoted
/// handler is tried again every so often.
#[test]
fn a_handler_that_keeps_handing_off_is_demoted_and_reprobed() {
    let record = Python::attach(|python| StepRecord::new(python.None(), Vec::new()));
    for _ in 0..super::DEMOTE_AFTER {
        assert!(record.should_step());
        record.handed_off();
    }
    assert!(!record.should_step(), "demoted after a run of hand-offs");
    let reprobed = (1..super::REPROBE_EVERY)
        .filter(|_| record.should_step())
        .count();
    assert_eq!(
        reprobed,
        1,
        "tried once in every {} calls",
        super::REPROBE_EVERY
    );
    record.finished();
    assert!(record.should_step(), "a finish restores stepping");
}

/// Demotion through the real path: a handler whose await is always pending
/// stops being stepped, and the step's poll no longer happens.
#[test]
fn an_always_pending_handler_stops_being_stepped() {
    Python::initialize();
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    return await probe.later(1, 10000)\n",
        );
        for _ in 0..super::DEMOTE_AFTER {
            match step(python, &harness).unwrap() {
                Stepped::Continue(continuation) => {
                    continuation.call_method0("close").unwrap();
                }
                Stepped::Finished(_) => panic!("always pending"),
            }
        }
        let started = harness.starts.load(Ordering::SeqCst);
        match step(python, &harness).unwrap() {
            Stepped::Continue(coroutine) => {
                let _ = coroutine.call_method0("close");
            }
            Stepped::Finished(_) => panic!("always pending"),
        }
        assert_eq!(
            harness.starts.load(Ordering::SeqCst),
            started,
            "a demoted handler goes to the driver without a step"
        );
    });
}

// ---------------------------------------------------------------------------
// The real API
// ---------------------------------------------------------------------------

/// `await auth.require_digest(...)` against the static backend, the default
/// script's REGISTER branch: the 401 leg and the authenticated leg both run
/// to their end in the step.
#[test]
fn a_digest_register_handler_runs_without_an_asyncio_task() {
    use crate::script::api::auth::PyAuth;
    use crate::script::api::request::{PyRequest, RequestAction};
    use crate::sip::builder::SipMessageBuilder;
    use crate::sip::message::Method;
    use crate::sip::uri::SipUri;
    use std::collections::HashMap;

    let register = |authorization: Option<String>| {
        let mut builder = SipMessageBuilder::new()
            .request(Method::Register, SipUri::new("example.com".to_string()))
            .via("SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-step".to_string())
            .to("<sip:alice@example.com>".to_string())
            .from("<sip:alice@example.com>;tag=step".to_string())
            .call_id("step-register@192.0.2.10".to_string())
            .cseq("1 REGISTER".to_string());
        if let Some(value) = authorization {
            builder = builder.header("Authorization", value);
        }
        PyRequest::new(
            Arc::new(Mutex::new(builder.content_length(0).build().unwrap())),
            "udp".to_string(),
            "192.0.2.10".to_string(),
            5060,
        )
    };
    let signed = || {
        let (realm, digest_uri) = ("example.com", "sip:example.com");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let nonce = format!("{now:016x}.test");
        let hash = |input: String| {
            crate::auth::hash_hex_public(crate::auth::DigestAlgorithm::Md5, input.as_bytes())
        };
        let ha1 = hash(format!("alice:{realm}:pass123"));
        let ha2 = hash(format!("REGISTER:{digest_uri}"));
        let response = hash(format!("{ha1}:{nonce}:{ha2}"));
        format!(
            "Digest username=\"alice\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{digest_uri}\", response=\"{response}\""
        )
    };

    Python::initialize();
    Python::attach(|python| {
        let mut realm_users = HashMap::new();
        realm_users.insert("alice".to_string(), "pass123".to_string());
        let mut users = HashMap::new();
        users.insert("example.com".to_string(), realm_users);
        let auth = Py::new(python, PyAuth::new(users, "example.com".to_string())).unwrap();

        let harness = harness(
            python,
            "if False:\n    from siphon import auth\nasync def handler(request):\n    return await auth.require_digest(request, realm='example.com')\n",
        );
        harness
            .module
            .bind(python)
            .setattr("auth", auth.bind(python))
            .unwrap();
        let siphon = SIPHON_FOR_TEST
            .with(|slot| {
                slot.borrow()
                    .as_ref()
                    .map(|module| module.clone_ref(python))
            })
            .unwrap();
        siphon
            .bind(python)
            .setattr("auth", auth.bind(python))
            .unwrap();

        let run = |request: PyRequest| {
            let request = Py::new(python, request).unwrap();
            let coroutine = harness
                .module
                .bind(python)
                .getattr("handler")
                .unwrap()
                .call1((request.bind(python),))
                .unwrap();
            let _runtime = pyo3_async_runtimes::tokio::get_runtime().enter();
            let outcome = match step_coroutine(python, &coroutine).unwrap() {
                Stepped::Finished(value) => value.extract::<bool>(python).unwrap(),
                Stepped::Continue(_) => {
                    panic!("require_digest on the static backend must not need a task")
                }
            };
            (outcome, request)
        };

        let (authenticated, challenged) = run(register(None));
        assert!(!authenticated);
        assert!(
            matches!(
                challenged.borrow(python).action(),
                RequestAction::Reply { code: 401, .. }
            ),
            "the 401 leg answers with a challenge"
        );

        let (authenticated, _) = run(register(Some(signed())));
        assert!(authenticated, "the authenticated leg passes");
    });
}

// ---------------------------------------------------------------------------
// Stop-the-world
// ---------------------------------------------------------------------------

/// The step's poll runs detached. A future whose first poll waits on a lock
/// held by a thread that is waiting for a stop-the-world would otherwise
/// wedge the collector and every thread that attaches.
#[test]
fn a_step_poll_waiting_on_a_lock_does_not_wedge_the_collector() {
    use crate::script::stop_the_world_tests::{collect_garbage_until, in_child};
    if !in_child(
        concat!(
            module_path!(),
            "::a_step_poll_waiting_on_a_lock_does_not_wedge_the_collector"
        ),
        Duration::from_secs(60),
    ) {
        return;
    }
    Python::initialize();
    let stop = Arc::new(AtomicBool::new(false));
    let held = Arc::new(AtomicBool::new(false));
    let holder = {
        let held = Arc::clone(&held);
        std::thread::spawn(move || {
            let guard = PROBE_LOCK.lock().unwrap();
            held.store(true, Ordering::SeqCst);
            // Collect while holding the lock, until the step's poll is waiting
            // for it and a few times after: each of those collections needs
            // the polling thread at a safe point, which it only is detached.
            let mut after_waiting = 0;
            while after_waiting < 5 {
                Python::attach(|python| {
                    python
                        .import("gc")
                        .unwrap()
                        .call_method0("collect")
                        .unwrap();
                });
                if PROBE_WAITING.load(Ordering::SeqCst) {
                    after_waiting += 1;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(guard);
        })
    };
    while !held.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
    let collector = collect_garbage_until(Arc::clone(&stop));
    Python::attach(|python| {
        let harness = harness(
            python,
            "async def handler():\n    return await probe.locked(5)\n",
        );
        match step(python, &harness).unwrap() {
            Stepped::Finished(value) => assert_eq!(value.extract::<i64>(python).unwrap(), 5),
            Stepped::Continue(_) => panic!("ready once the lock is free"),
        }
    });
    stop.store(true, Ordering::SeqCst);
    holder.join().unwrap();
    collector.join().unwrap();
}
