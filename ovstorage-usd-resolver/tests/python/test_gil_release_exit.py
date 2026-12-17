# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Real CPython daemon shutdown, without an SDK/provider or Python headers."""
import os
from pathlib import Path
import subprocess
import sys
import unittest

_PREAMBLE = r'''
import atexit
import ctypes
import importlib.util
import os
from pathlib import Path
import sys
import threading

source, library = sys.argv[1:]
_dll_dir = os.add_dll_directory(str(Path(library).parent)) if os.name == "nt" else None
spec = importlib.util.spec_from_file_location("resolver_exit_test", source,
    submodule_search_locations=[str(Path(source).parent)])
resolver = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = resolver
spec.loader.exec_module(resolver)
api = ctypes.CDLL(library)
held = ctypes.PyDLL(library)
api.install.argtypes = [ctypes.c_void_p] * 4
api.install.restype = None
for name in (
    "wait_admitted",
    "arm_successive_waits",
    "wait_successive_ready",
    "reprobe_wait_p1_in_flight",
    "reprobe_wait_p2_in_flight",
    "ovs_python_quiesce_traces",
):
    getattr(api, name).argtypes = []
    getattr(api, name).restype = None
for name in ("reprobe_setup", "reprobe_wait_first_coalesce_and_write"):
    getattr(api, name).argtypes = []
    getattr(api, name).restype = ctypes.c_int
for name in (
    "admission_closed",
    "restore_finished",
    "blocking_wait",
    "successive_wait_a",
    "successive_wait_b",
    "successive_finished",
    "reprobe_p1",
    "reprobe_waiter",
    "reprobe_p2",
    "reprobe_finished",
):
    getattr(held, name).argtypes = []
    getattr(held, name).restype = ctypes.c_int
functions = resolver._gil_release_functions()
assert functions is not None
api.install(*functions)
'''


class GilReleaseExitTests(unittest.TestCase):
    def _run_child(self, body: str, expected_stdout: str) -> None:
        source = Path(__file__).resolve().parents[2] / "python/ovstorage_usd_resolver_kit_25_11/__init__.py"
        # Parent watchdog turns an abort, hang, or atexit assertion into failure.
        result = subprocess.run(
            [sys.executable, "-c", _PREAMBLE + body, str(source),
             os.environ["OVS_TEST_GIL_RELEASE_PROBE"]],
            text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn(expected_stdout, result.stdout)

    @unittest.skipUnless(os.environ.get("OVS_TEST_GIL_RELEASE_PROBE"), "native probe not built")
    def test_daemon_wait_at_exit(self):
        self._run_child(r'''
def shutdown():
    # Exercise the real package's unconditional atexit CDLL shutdown path.
    resolver._quiesce_traces(api)
    assert held.admission_closed() == 1
    # No join: drain itself must finish RestoreThread before finalization.
    assert held.restore_finished() == 1
    print("drained daemon", flush=True)
atexit.register(shutdown)
worker = threading.Thread(target=held.blocking_wait, daemon=True)
worker.start()
api.wait_admitted()
# Deliberately do not join or release: only atexit quiesce opens the latch.
''', "drained daemon")

    @unittest.skipUnless(os.environ.get("OVS_TEST_GIL_RELEASE_PROBE"), "native probe not built")
    def test_daemon_successive_waits_at_exit(self):
        self._run_child(r'''
api.arm_successive_waits()
def shutdown():
    resolver._quiesce_traces(api)
    assert held.admission_closed() == 1
    assert held.successive_finished() == 1
    print("drained successive waits", flush=True)
atexit.register(shutdown)
daemon_a = threading.Thread(target=held.successive_wait_a, daemon=True)
daemon_b = threading.Thread(target=held.successive_wait_b, daemon=True)
daemon_a.start()
daemon_b.start()
api.wait_successive_ready()
''', "drained successive waits")

    @unittest.skipUnless(os.environ.get("OVS_TEST_GIL_RELEASE_PROBE"), "native probe not built")
    def test_daemon_reprobe_continuation_at_exit(self):
        self._run_child(r'''
assert api.reprobe_setup() == 1
def shutdown():
    resolver._quiesce_traces(api)
    assert held.admission_closed() == 1
    assert held.reprobe_finished() == 1
    print("drained reprobe continuation", flush=True)
atexit.register(shutdown)
p1 = threading.Thread(target=held.reprobe_p1, daemon=True)
p1.start()
api.reprobe_wait_p1_in_flight()
reprober = threading.Thread(target=held.reprobe_waiter, daemon=True)
reprober.start()
assert api.reprobe_wait_first_coalesce_and_write() == 1
p2 = threading.Thread(target=held.reprobe_p2, daemon=True)
p2.start()
api.reprobe_wait_p2_in_flight()
''', "drained reprobe continuation")


if __name__ == "__main__":
    unittest.main()
