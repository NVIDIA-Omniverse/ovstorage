# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Run the current front against a frozen API-1 DSO, not a real OpenUSD/ovstorage SDK."""
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest

from front_support import PROJECT, elf_image


class Handle(ctypes.Structure):
    _fields_ = [("state", ctypes.c_void_p), ("vtable", ctypes.c_void_p)]


Release = ctypes.CFUNCTYPE(None, ctypes.c_void_p)


class Vtable(ctypes.Structure):
    _fields_ = [("release", Release)]


def fake_ovstorage(events):
    class InvalidArgumentError(Exception):
        pass

    class LayerBase:
        def __init__(self, path):
            # The fixture checks this expected path byte-for-byte on successful init.
            self.path = ctypes.create_string_buffer(str(path).encode("utf-8"))
            self.vtable = Vtable(Release(lambda state: events.append(("release", state))))
            self.box = Handle(ctypes.addressof(self.path), ctypes.addressof(self.vtable))

        def export_handle(self):
            events.append("export")
            return ctypes.addressof(self.box)

        @staticmethod
        def import_handle(address):
            box = Handle.from_address(address)
            events.append(("import", box.state, box.vtable))
            if not box.state or not box.vtable:
                raise InvalidArgumentError("empty handle")
            Vtable.from_address(box.vtable).release(box.state)
            box.state = box.vtable = None

    def free_exported_handle(address):
        # Record the box at free time; Python owns the fixture allocations.
        box = Handle.from_address(address)
        events.append(("free", box.state, box.vtable))

    storage = ModuleType("ovstorage")
    storage.LayerBase = LayerBase
    storage.InvalidArgumentError = InvalidArgumentError
    storage.free_exported_handle = free_exported_handle
    return storage


class FrozenContractTests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("OVS_TEST_API1_CORE") and os.environ.get("OVS_TEST_WRONG_API_CORE"),
        "frozen API-1 fixtures not supplied",
    )
    def test_rc8_contract(self):
        # A fresh interpreter both isolates process state and lets the parent
        # remove the staged DLLs after Windows has unloaded them.
        with TemporaryDirectory() as root:
            subprocess.run(
                [sys.executable, "-E", "-S", "-B", __file__, "--check", root,
                 os.environ["OVS_TEST_API1_CORE"], os.environ["OVS_TEST_WRONG_API_CORE"]],
                check=True, timeout=30,
            )

    def check_contract(self, root, rc8_library, wrong_api_library):
        events = []
        storage = sys.modules["ovstorage"] = fake_ovstorage(events)
        sys.path[:0] = [str(root), str(PROJECT)]
        import ovstorage_usd_resolver as front

        host = root / "openusd-é"
        host.write_bytes(elf_image(b"host"))
        match = "gnu-build-id:686f7374"
        builds = root / "builds"
        wrong = builds / "00-wrong-api"
        rc8 = builds / "01-rc8"

        def write_receipt(build, identity):
            (build / "build-info.json").write_text(json.dumps({
                "schema": 1, "api_version": 1, "resolver_version": "0.2.0", "flavour": "rc8",
                "openusd": {"build_id": identity},
            }), encoding="utf-8")

        # Stage the rc8 layout independently of the front's current path helper.
        core_name = {
            "win32": "ovstorage_usd_resolver_core.dll",
            "darwin": "libovstorage_usd_resolver_core.dylib",
        }.get(sys.platform, "libovstorage_usd_resolver_core.so")
        for build, library in ((wrong, wrong_api_library), (rc8, rc8_library)):
            dest = build / "lib" / core_name
            dest.parent.mkdir(parents=True)
            shutil.copyfile(library, dest)
            write_receipt(build, match)

        # Build receipts use numeric versions; model rc8 vs rc9 in distribution metadata.
        for name, version in (("ovstorage_usd_resolver", "0.2.0rc9"), ("rc8_flavour", "0.2.0rc8")):
            dist = root / f"{name}-{version}.dist-info"
            dist.mkdir()
            (dist / "METADATA").write_text(
                f"Metadata-Version: 2.1\nName: {name.replace('_', '-')}\nVersion: {version}\n", encoding="utf-8",
            )
        (root / "rc8_flavour-0.2.0rc8.dist-info" / "entry_points.txt").write_text(
            "[ovstorage_usd_resolver.flavours]\nhost = rc8_flavour:Flavour\n", encoding="utf-8",
        )
        (root / "rc8_flavour.py").write_text(
            "from pathlib import Path\n"
            "class Flavour:\n"
            "    @staticmethod\n"
            f"    def host_openusd_library(): return {str(host)!r}\n"
            "    @staticmethod\n"
            f"    def build_directories(): return sorted(Path({str(builds)!r}).iterdir())\n",
            encoding="utf-8",
        )

        with self.assertRaisesRegex(RuntimeError, "API version 2, expected 1"):
            front.initialize(storage.LayerBase(host))
        self.assertEqual(events, [])
        write_receipt(wrong, "gnu-build-id:00")

        stack = storage.LayerBase(host)
        state, vtable = stack.box.state, stack.box.vtable
        with self.assertRaisesRegex(RuntimeError, r"^\[invalid-argument\] expected a stack and OpenUSD path$"):
            front._core.Core(rc8).initialize(stack, "")
        self.assertEqual(events, ["export", ("import", state, vtable), ("release", state), ("free", None, None)])
        events.clear()

        stack = storage.LayerBase(root / "wrong-path")
        state = stack.box.state
        with self.assertRaisesRegex(RuntimeError, r"^\[build-mismatch\] OpenUSD path mismatch \(é\)$"):
            front.initialize(stack)
        self.assertEqual(events, ["export", ("release", state), ("import", None, None), ("free", None, None)])
        events.clear()

        stack = storage.LayerBase(host)
        state = stack.box.state
        front.initialize(stack)
        self.assertEqual(events, ["export", ("free", None, None)])
        self.assertEqual(front.shutdown(), 259)
        self.assertEqual(front.shutdown(), 0)
        self.assertEqual(events, ["export", ("free", None, None), ("release", state)])


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check"]:
        FrozenContractTests().check_contract(*(Path(arg).resolve() for arg in sys.argv[2:]))
    else:
        unittest.main()
