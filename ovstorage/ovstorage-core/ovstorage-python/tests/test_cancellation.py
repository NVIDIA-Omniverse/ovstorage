# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Cancellation propagation through composed layer dispatch."""

from __future__ import annotations

import asyncio
import os
import pathlib
import signal
import subprocess
import sys

import pytest

import conftest


pytestmark = pytest.mark.asyncio


async def test_foreign_teardown_probe_bounds_timeout() -> None:
    """The GIL-free probe rejects waits beyond its five-second diagnostic cap."""
    script = """
import ovstorage
import ovstorage.ovstorage as native

# A fresh process has no foreign calls, so accepted waits complete immediately.
assert native._foreign_teardown_pending() == (0, 0)
assert native._pending_export_count() == 0
assert native._export_drop_count() == 0
assert '_pending_export_count' not in native.__all__
assert '_export_drop_count' not in native.__all__
for timeout in (0.0, 1.0, 5.0):
    assert native._quiesce_foreign_teardown(timeout_seconds=timeout) is True
for timeout in (-1.0, float('nan'), float('inf'), -float('inf'), 5.000001, 1e18, 1e300):
    try:
        native._quiesce_foreign_teardown(timeout)
    except ovstorage.InvalidArgumentError as error:
        assert 'timeout_seconds must be finite and between 0 and 5 seconds' in str(error)
    else:
        raise AssertionError(f'accepted invalid timeout: {timeout}')
print('FOREIGN-TEARDOWN-TIMEOUT-BOUNDED', flush=True)
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "FOREIGN-TEARDOWN-TIMEOUT-BOUNDED" in result.stdout, result.stdout


async def test_cancelled_read_does_not_wedge_stack(stack_factory) -> None:
    """Cancelling an IN-FLIGHT native read leaves that stack usable.

    `asyncio.sleep(0)` is what makes the scenario in-flight: methods return
    coroutines and dispatch nothing until stepped, so cancelling straight after
    `ensure_future` would abandon the task before `_dispatch` started a Rust
    operation at all. The near side — cancel before the first step — is covered
    in `test_coroutine_contract.py`.

    **What this can and cannot observe.** It pins that the stack survives:
    afterwards, `slow` still answers, and a second stack on the same root still
    round-trips. It does *not* observe the native operation being torn down —
    `pytest.raises(asyncio.CancelledError)` is satisfied by asyncio alone, and
    no Python-visible counter tracks a plugin read. A build where cancellation
    never reached Rust, leaving five reads parked on their delays, would still
    pass every assertion here. Proving the teardown needs plugin-side
    instrumentation this suite does not have; claiming it without that is how
    `test_cancel_before_first_step_on_a_slow_plugin_read` came to be deleted.
    """
    from conftest import make_test_connection_request

    root = "test://py-cancel/"
    slow = await stack_factory(request=make_test_connection_request(root, test_read_delay_ms=10_000))
    for index in range(5):
        pending = asyncio.ensure_future(
            slow.read_bytes(f"{root}object-{index}", max_bytes=1024)
        )
        # One tick is enough: the setup closure runs on the first step and
        # spawns the native read, which then parks on the 10s delay.
        await asyncio.sleep(0)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending

    # The stack whose reads were cancelled must still answer. The tail below
    # exercises a *different* stack, so on its own it would pass with `slow`
    # left wedged — this is the one assertion that touches the same object the
    # cancellations went through. Bounded, because a wedge presents as a hang.
    connections = await asyncio.wait_for(slow.list_connections(), timeout=5)
    assert isinstance(connections, list)

    fast = await stack_factory(request=make_test_connection_request(root))
    await fast.write(root + "fast.bin", b"ok")
    data, _info = await fast.read_bytes(root + "fast.bin")
    assert data == b"ok"


async def test_native_watch_stream_cancellation(tmp_path) -> None:
    """Cancelling a pending native watch pull drops its producer token."""
    import ovstorage

    request = ovstorage.ConnectionRequest("file")
    request.add_config("root", ovstorage.ConfigValue.string(str(tmp_path)))
    stack = await (
        ovstorage.Stack(root="files")
        .backend(ovstorage.file.FileBackend("files"))
        .connection("files", request)
        .build()
    )
    # A short poll interval keeps teardown prompt: the parked native pull only
    # observes the stream token at a poll tick, so a 60s interval would leave
    # the producer bridge task parked for up to a minute after this test ends.
    # The pull is still deterministically pending — with no filesystem changes
    # a poll tick yields nothing, so the first pull never resolves on its own.
    stream = await stack.watch_directory(f"file://{tmp_path}", poll_interval_seconds=0.1)
    # Opening the native stream completes its initial filesystem snapshot; it
    # does not emit that snapshot as a change event. The first pull therefore
    # waits for a real change and is safe to cancel deterministically.
    pending = asyncio.ensure_future(anext(stream))
    # Step it first, so the pull is genuinely outstanding against the native
    # stream. Without this the task is cancelled before `__anext__` runs, no
    # per-pull token is ever issued, and the biased-select path this test
    # exists to cover is never entered.
    await asyncio.sleep(0)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    # The cancelled pull only abandons that receive; the producer stays parked
    # on the (60s-interval) native poll. Close deterministically so the bridge
    # task quiesces now instead of leaking into whichever later test asserts
    # global bridge quiescence.
    await stream.aclose()


# How long the parent gives the child to exit after SIGINT. Generous against the
# honest worst case: the crate's shutdown fence can spend one second waiting for
# bridge tasks, foreign teardown and active export drops together, and two more
# draining admitted threads before finalization even starts, so a child that
# reaches its exit path still has two seconds of margin.
_EXIT_BUDGET_SECONDS = 5.0
# When the child dumps its own thread stacks if it has not managed to exit. It
# has to land inside the budget above: the parent kills the child at the
# deadline, and a dump armed to fire after that would never be written.
_EXIT_DUMP_SECONDS = 2.5


def _describe_threads(pid: int) -> str:
    """Thread names, scheduler states and kernel wait channels of a live process.

    Read from procfs, so it needs neither a debugger nor ptrace permission --
    the hosted CI runners ship neither gdb nor py-spy, and this is the only
    native-side view of a wedged child available there. The thread names are
    what make it legible: the crate names its tokio workers (`ovs-py`), the
    plugin runtime (`ovs-plugin-rt`) and the retirement hop (`ovs-layer-retire`),
    so the snapshot says which of them are still alive and what each is blocked
    in. Best effort throughout: a thread can exit between the listing and the
    read, and some kernels hide `wchan`, so a field that cannot be read is
    reported as such rather than raised.
    """
    task_dir = pathlib.Path(f"/proc/{pid}/task")
    if not task_dir.is_dir():
        return "  (no procfs task directory on this platform)"
    lines = []
    for task in sorted(task_dir.iterdir(), key=lambda entry: int(entry.name)):
        fields = {}
        for name in ("comm", "wchan"):
            try:
                fields[name] = (task / name).read_text().strip()
            except OSError as error:
                fields[name] = f"<{type(error).__name__}>"
        try:
            # The scheduler state is the field after the parenthesised comm,
            # which may itself contain spaces, so split after the last ')'.
            fields["state"] = (task / "stat").read_text().rpartition(")")[2].split()[0]
        except (OSError, IndexError) as error:
            fields["state"] = f"<{type(error).__name__}>"
        # Which signals the thread blocks, which are pending on it, and which
        # are pending on the process (the same in every thread). SIGINT is
        # mask bit 0x2: blocked by every thread and pending on the process
        # means no thread could take it; pending nowhere means it was
        # delivered and handled.
        masks = {"SigBlk": "?", "SigPnd": "?", "ShdPnd": "?"}
        try:
            for line in (task / "status").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in masks:
                    masks[key] = value.strip()
        except OSError as error:
            masks = {key: f"<{type(error).__name__}>" for key in masks}
        lines.append(
            f"  tid {task.name}: {fields['comm']} state={fields['state']} "
            f"wchan={fields['wchan']} blocked={masks['SigBlk']} "
            f"pending={masks['SigPnd']} process_pending={masks['ShdPnd']}"
        )
    return "\n".join(lines) or "  (no threads listed)"


@pytest.mark.skipif(sys.platform == "win32", reason="SIGINT path is Unix-only")
def test_sigint_terminates_composed_slow_read_subprocess() -> None:
    """The process signal path also cancels a composer-created operation.

    The child reports on its own exit, because the one failure this test has
    produced in practice -- the interpreter cancelling the read correctly and
    then not exiting -- is invisible from the parent: by the time the parent
    gives up, all it can do is kill the child, and a killed child leaves no
    account of where it was. So the child prints a marker from an ``atexit``
    handler that runs before the crate's shutdown fence (``atexit`` is
    last-in-first-out, and the fence is registered at import), together with
    the bridge-task and foreign-teardown counts the fence is about to wait on;
    and once it has decided to exit it arms ``faulthandler`` to dump every
    Python thread's stack to stderr if it is still alive ``_EXIT_DUMP_SECONDS``
    later. On the timeout path the parent adds a procfs snapshot of the child's
    threads, taken before the kill, and the child's stderr, which carries both
    of the above plus any warning the fence itself emitted.
    """
    plugin_dir = os.environ["OVSTORAGE_PLUGIN_DIR"]
    root = "test://py-cancel-sigint/"
    script = f"""
import asyncio
import atexit
import faulthandler
import signal
import socket
import sys
import ovstorage
import ovstorage.ovstorage as native

def _report_exit_progress():
    # Registered after the import, so this runs before the crate's fence.
    print('ATEXIT bridge_tasks=' + str(native._bridge_task_count()),
          'foreign_teardown=' + str(native._foreign_teardown_pending()),
          'pending_exports=' + str(native._pending_export_count()),
          'export_drops=' + str(native._export_drop_count()),
          file=sys.stderr, flush=True)

atexit.register(_report_exit_progress)

async def main():
    # asyncio.run installs its SIGINT handler with signal.signal (3.11+), and
    # on 3.10 the default handler stays; neither sets a wakeup fd, which only
    # loop.add_signal_handler does. A SIGINT that arrives after the loop's
    # last signal check and before it blocks in epoll_wait is recorded at C
    # level, and nothing wakes the loop: it sleeps until the read ends 30 s
    # later and never runs the handler. A wakeup socket the loop reads makes
    # that signal wake it, and the handler that then runs is whichever one
    # asyncio.run left in place.
    loop = asyncio.get_running_loop()
    wake_read, wake_write = socket.socketpair()
    wake_read.setblocking(False)
    wake_write.setblocking(False)
    loop.add_reader(wake_read, lambda: wake_read.recv(64))
    signal.set_wakeup_fd(wake_write.fileno(), warn_on_full_buffer=False)
    request = ovstorage.ConnectionRequest('test')
    request.add_config('test_root', ovstorage.ConfigValue.string({root!r}))
    request.add_config('test_caps', ovstorage.ConfigValue.string('full'))
    request.add_config('test_read_delay_ms', ovstorage.ConfigValue.int_(30_000))
    stack = (ovstorage.Stack(root='routes', allow_test_plugins=True)
        .with_registry(ovstorage.PluginRegistry([sys.argv[1], sys.argv[2]]))
        .router(ovstorage.router.Router('routes', ['test']))
        .backend(ovstorage.plugin.PluginBackend('test', 'test'))
        .connection('test', request))
    built = await stack.build()
    read = asyncio.ensure_future(built.read_bytes({(root + 'object')!r}, max_bytes=1024))
    await asyncio.sleep(0)
    print('READY', flush=True)
    await read

try:
    asyncio.run(main())
except (KeyboardInterrupt, asyncio.CancelledError):
    # Printed BEFORE exiting, so the parent can tell "the signal cancelled the
    # read" from "the signal cancelled the read and then the interpreter hung
    # on the way out". Those are different defects and the process exit code
    # alone cannot distinguish them.
    print('CANCELLED', flush=True)
    # Armed only now that the process has decided to exit, so a slow start
    # cannot trip it. The watchdog thread needs no GIL and CPython tears it
    # down late in finalization, after atexit, the final collection and module
    # teardown -- so a stall anywhere in those is dumped to stderr while the
    # parent is still waiting.
    faulthandler.dump_traceback_later({_EXIT_DUMP_SECONDS}, exit=False)
    sys.exit(130)
"""
    plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_test_abi"))
    core_plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_core"))
    process = subprocess.Popen(
        [sys.executable, "-c", script, plugin, core_plugin],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    assert process.stderr is not None
    assert process.stdout.readline().strip() == "READY", process.stderr.read()
    process.send_signal(signal.SIGINT)
    # `communicate` waits and drains together, so a child that writes more than
    # a pipe buffer cannot deadlock the wait.
    try:
        out, err = process.communicate(timeout=_EXIT_BUDGET_SECONDS)
        timed_out = False
        threads = ""
    except subprocess.TimeoutExpired:
        # Snapshot the live threads first: the kill below is what destroys them.
        threads = _describe_threads(process.pid)
        process.kill()
        out, err = process.communicate()
        timed_out = True
    cancelled = "CANCELLED" in out

    # Assert the premise before the conclusion. This test's name is about
    # cancellation, but a bare "did it exit in time?" cannot tell cancellation
    # from teardown: an interpreter that cancels the read correctly and then
    # hangs in finalization looks identical to one that ignored the signal. The
    # two need different fixes and only one of them is this test's subject, so
    # the failure says which it saw rather than asserting the one it assumed.
    if timed_out:
        verdict = (
            f"the subprocess did not exit within {_EXIT_BUDGET_SECONDS:g}s of "
            "SIGINT. It DID observe the cancellation (it printed CANCELLED), so "
            "the composed read was cancelled correctly and the process then hung "
            "on the way out — this is an interpreter/teardown failure, not a "
            "cancellation one."
            if cancelled
            else "SIGINT did not cancel the composed read: the subprocess never "
            "reached its KeyboardInterrupt handler (no CANCELLED marker) and did "
            f"not exit within {_EXIT_BUDGET_SECONDS:g}s."
        )
        raise AssertionError(
            f"{verdict}\n"
            f"child threads at the deadline, before the kill:\n{threads}\n"
            f"child stderr (atexit marker, faulthandler dump, fence warnings):\n{err}"
        ) from None

    assert cancelled, (
        "the subprocess exited without printing CANCELLED, so something other "
        f"than the SIGINT cancellation path ended it. stderr:\n{err}"
    )
    assert process.returncode != 0


# The signals every thread ovstorage starts blocks, so that a process-directed
# one reaches a thread the host owns (`ovstorage_layer::host_signals`).
_HOST_SIGNALS = (
    signal.SIGHUP,
    signal.SIGINT,
    signal.SIGQUIT,
    signal.SIGTERM,
    signal.SIGUSR1,
    signal.SIGUSR2,
    signal.SIGALRM,
    signal.SIGWINCH,
) if sys.platform != "win32" else ()


def _threads_receiving_host_signals(pid: int) -> list[str]:
    """Every thread of ``pid`` except its main thread that leaves a host signal unblocked.

    Read from each thread's ``SigBlk`` mask in procfs, so the answer covers
    whatever threads exist, named or not.
    """
    offenders = []
    for task in pathlib.Path(f"/proc/{pid}/task").iterdir():
        if int(task.name) == pid:
            continue
        try:
            comm = (task / "comm").read_text().strip()
            status = (task / "status").read_text()
        except OSError:
            continue  # the thread exited between the listing and the read
        blocked = int(
            next(line for line in status.splitlines() if line.startswith("SigBlk:")).split()[1],
            16,
        )
        unblocked = [
            sig.name for sig in _HOST_SIGNALS if not blocked & (1 << (int(sig) - 1))
        ]
        if unblocked:
            offenders.append(f"tid {task.name} ({comm}) leaves {', '.join(unblocked)} unblocked")
    return offenders


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads thread signal masks from procfs")
def test_native_threads_leave_host_signals_to_the_main_thread() -> None:
    """Only the interpreter's main thread can receive a process-directed SIGINT.

    The kernel hands a process-directed signal to any thread that does not
    block it. CPython runs Python handlers only on the main thread, and an
    ``asyncio.run`` loop sleeping in its selector is woken only when the
    signal interrupts that thread, so a Ctrl-C taken by a native thread leaves
    a pending read uncancelled until the read ends by itself. The child holds
    a composed read open, which starts the binding's runtime, the plugin
    runtime and the composer's bridge threads; every thread other than the
    main one must block the host signals. The check reads the masks rather
    than racing a signal, so a thread that does not block them fails every
    run, whatever its name.
    """
    plugin_dir = os.environ["OVSTORAGE_PLUGIN_DIR"]
    root = "test://py-cancel-signal-mask/"
    script = f"""
import asyncio
import sys
import ovstorage

async def main():
    request = ovstorage.ConnectionRequest('test')
    request.add_config('test_root', ovstorage.ConfigValue.string({root!r}))
    request.add_config('test_caps', ovstorage.ConfigValue.string('full'))
    request.add_config('test_read_delay_ms', ovstorage.ConfigValue.int_(30_000))
    stack = (ovstorage.Stack(root='routes', allow_test_plugins=True)
        .with_registry(ovstorage.PluginRegistry([sys.argv[1], sys.argv[2]]))
        .router(ovstorage.router.Router('routes', ['test']))
        .backend(ovstorage.plugin.PluginBackend('test', 'test'))
        .connection('test', request))
    built = await stack.build()
    read = asyncio.ensure_future(built.read_bytes({(root + 'object')!r}, max_bytes=1024))
    await asyncio.sleep(0.2)
    print('READY', flush=True)
    await read

asyncio.run(main())
"""
    plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_test_abi"))
    core_plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_core"))
    process = subprocess.Popen(
        [sys.executable, "-c", script, plugin, core_plugin],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout is not None
        assert process.stderr is not None
        assert process.stdout.readline().strip() == "READY", process.stderr.read()
        offenders = _threads_receiving_host_signals(process.pid)
        threads = _describe_threads(process.pid)
    finally:
        process.kill()
        process.communicate()
    assert not offenders, (
        "native threads can receive a process-directed host signal, so Ctrl-C "
        "can miss the interpreter's main thread:\n  "
        + "\n  ".join(offenders)
        + f"\nall threads:\n{threads}"
    )


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no per-thread signal mask")
def test_a_signal_the_host_keeps_blocked_stays_pending_through_native_work() -> None:
    """A host that blocks SIGTERM to ``sigwait`` for it still receives it there.

    The child blocks SIGTERM before importing ovstorage, queues one, and then
    writes and reads through a native stack, whose results the binding
    converts on its own threads while attached to the interpreter. No
    ovstorage thread may unblock it, so the signal stays pending until the
    host's ``sigwait`` consumes it; a thread that unblocked it would let the
    default action terminate the process.
    """
    plugin_dir = os.environ["OVSTORAGE_PLUGIN_DIR"]
    root = "test://py-cancel-sigwait/"
    script = f"""
import asyncio
import os
import signal
import sys

signal.pthread_sigmask(signal.SIG_BLOCK, {{signal.SIGTERM}})
import ovstorage

async def main():
    request = ovstorage.ConnectionRequest('test')
    request.add_config('test_root', ovstorage.ConfigValue.string({root!r}))
    request.add_config('test_caps', ovstorage.ConfigValue.string('full'))
    stack = (ovstorage.Stack(root='routes', allow_test_plugins=True)
        .with_registry(ovstorage.PluginRegistry([sys.argv[1], sys.argv[2]]))
        .router(ovstorage.router.Router('routes', ['test']))
        .backend(ovstorage.plugin.PluginBackend('test', 'test'))
        .connection('test', request))
    built = await stack.build()
    os.kill(os.getpid(), signal.SIGTERM)
    await built.write({(root + 'object')!r}, b'hello')
    data, _info = await built.read_bytes({(root + 'object')!r})
    assert data == b'hello', data

asyncio.run(main())
assert signal.SIGTERM in signal.sigpending()
assert signal.sigwait({{signal.SIGTERM}}) == signal.SIGTERM
print('SIGWAITED', flush=True)
"""
    plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_test_abi"))
    core_plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_core"))
    completed = subprocess.run(
        [sys.executable, "-c", script, plugin, core_plugin],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0 and "SIGWAITED" in completed.stdout, (
        f"returncode {completed.returncode}\nstdout:\n{completed.stdout}\n"
        f"stderr:\n{completed.stderr}"
    )


@pytest.mark.skipif(sys.platform == "win32", reason="Composed subprocess teardown is Unix-only")
def test_fence_settles_teardown_of_a_cancelled_composed_read() -> None:
    """The fence settles host-side teardown after cancelling a composed read.

    Pending teardown must be (0, 0) immediately after the fence: that is its
    guarantee for host-minted pins and retirements. The core plugin image's
    retire thread releases a host export. The binding lifecycle count observes
    active export drops in debug and release builds, and the fence polls them
    within its existing settle/drain budgets. The other image can still own
    an export whose drop slot has not begun, so the total export count is
    settled with a bounded poll after the fence. Merely retaining an export
    does not trigger a settle warning. The public export diagnostic remains
    debug-only. A subprocess isolates the fence's process-global closure.
    """
    plugin_dir = os.environ["OVSTORAGE_PLUGIN_DIR"]
    root = "test://py-cancel-fence/"
    script = f"""
import asyncio
import gc
import sys
import time
import ovstorage
import ovstorage.ovstorage as native

async def main():
    request = ovstorage.ConnectionRequest('test')
    request.add_config('test_root', ovstorage.ConfigValue.string({root!r}))
    request.add_config('test_caps', ovstorage.ConfigValue.string('full'))
    request.add_config('test_read_delay_ms', ovstorage.ConfigValue.int_(30_000))
    stack = (ovstorage.Stack(root='routes', allow_test_plugins=True)
        .with_registry(ovstorage.PluginRegistry([sys.argv[1], sys.argv[2]]))
        .router(ovstorage.router.Router('routes', ['test']))
        .backend(ovstorage.plugin.PluginBackend('test', 'test'))
        .connection('test', request))
    built = await stack.build()
    # Build completions can publish before their own pins are released.
    assert native._quiesce_foreign_teardown(1.0), 'build teardown did not settle'
    read = asyncio.ensure_future(built.read_bytes({(root + 'object')!r}, max_bytes=1024))
    await asyncio.sleep(0)
    deadline = time.monotonic() + 5.0
    pending = native._foreign_teardown_pending()
    while pending[0] == 0 and time.monotonic() < deadline:
        await asyncio.sleep(0.01)
        pending = native._foreign_teardown_pending()
    assert pending[0] > 0, ('read never minted a foreign call', pending)
    assert native._pending_export_count() > 0, 'composed child export was not counted'
    read.cancel()
    try:
        await read
    except asyncio.CancelledError:
        pass
    else:
        raise AssertionError('composed read was not cancelled')
    del read, built, stack
    gc.collect()

    native._fence_bridge_gil()
    pending = native._foreign_teardown_pending()
    assert pending == (0, 0), pending
    deadline = time.monotonic() + 5.0
    pending_exports = native._pending_export_count()
    while pending_exports > 0 and time.monotonic() < deadline:
        time.sleep(0.01)
        pending_exports = native._pending_export_count()
    assert pending_exports == 0, pending_exports
    assert native._export_drop_count() == 0

    live_exports = native._live_export_count()
    assert live_exports == 0, live_exports

asyncio.run(main())
print('FENCE-TEARDOWN-SETTLED', flush=True)
"""
    plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_test_abi"))
    core_plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_core"))
    result = subprocess.run(
        [sys.executable, "-c", script, plugin, core_plugin],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "FENCE-TEARDOWN-SETTLED" in result.stdout, result.stdout
    assert "Exception ignored in atexit callback" not in result.stderr, result.stderr
    assert "RuntimeWarning" not in result.stderr, result.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="Composed subprocess teardown is Unix-only")
def test_fence_does_not_wait_for_a_retained_composed_stack() -> None:
    """A live composed stack's retained export is not teardown in progress.

    A module global or notebook variable can retain the stack through atexit.
    The fence must return without waiting for that owner to release its export,
    in debug and release builds. The debug tripwire diagnoses retained exports
    separately; this child releases the stack before that exit callback runs.
    """
    plugin_dir = os.environ["OVSTORAGE_PLUGIN_DIR"]
    root = "test://py-retained-fence/"
    script = f"""
import asyncio
import gc
import sys
import time
import ovstorage
import ovstorage.ovstorage as native

async def main():
    request = ovstorage.ConnectionRequest('test')
    request.add_config('test_root', ovstorage.ConfigValue.string({root!r}))
    request.add_config('test_caps', ovstorage.ConfigValue.string('full'))
    stack = (ovstorage.Stack(root='routes', allow_test_plugins=True)
        .with_registry(ovstorage.PluginRegistry([sys.argv[1], sys.argv[2]]))
        .router(ovstorage.router.Router('routes', ['test']))
        .backend(ovstorage.plugin.PluginBackend('test', 'test'))
        .connection('test', request))
    built = await stack.build()
    assert native._quiesce_foreign_teardown(1.0), 'build teardown did not settle'
    assert native._foreign_teardown_pending() == (0, 0)
    assert native._pending_export_count() > 0, 'composed child export was not counted'
    assert native._export_drop_count() == 0

    started = time.monotonic()
    assert native._fence_bridge_gil() is True
    elapsed = time.monotonic() - started
    # A held export cannot finish until this owner releases it. Waiting on its
    # total count would consume the fence's full three-second budget.
    assert elapsed < 2.0, ('fence waited for a retained export', elapsed)
    assert native._foreign_teardown_pending() == (0, 0)
    assert native._export_drop_count() == 0
    assert native._pending_export_count() > 0

    del built, stack
    gc.collect()
    deadline = time.monotonic() + 5.0
    pending_exports = native._pending_export_count()
    while pending_exports > 0 and time.monotonic() < deadline:
        # The callback resuming await stack.build() can retain its completed
        # future and stack result until this coroutine yields to the loop.
        await asyncio.sleep(0.01)
        pending_exports = native._pending_export_count()
    assert pending_exports == 0, pending_exports
    assert native._export_drop_count() == 0
    assert native._live_export_count() == 0

asyncio.run(main())
print('RETAINED-STACK-FENCE-PROMPT', flush=True)
"""
    plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_test_abi"))
    core_plugin = os.path.join(plugin_dir, conftest.shared_library_name("ovstorage_plugin_core"))
    result = subprocess.run(
        [sys.executable, "-c", script, plugin, core_plugin],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "RETAINED-STACK-FENCE-PROMPT" in result.stdout, result.stdout
    assert "Exception ignored in atexit callback" not in result.stderr, result.stderr
    assert "RuntimeWarning" not in result.stderr, result.stderr
