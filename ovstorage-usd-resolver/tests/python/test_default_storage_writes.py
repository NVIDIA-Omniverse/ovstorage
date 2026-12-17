# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""set_default_storage serves writes, and an explicit bind overrides it.

Two file-backed storages over different roots, driven through the real Python
package and bootstrap. Wheel CI uses the pinned nopy SDK and opens stages via
a ctypes.CDLL probe that releases the GIL. The direct pxr.Usd.Stage.Open
trace test path runs only when the selected SDK supplies its own bindings.
"""

import argparse
import ctypes
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import unittest
import weakref

# Codes of ovs_test_open_define_save.
OK, OPEN_FAILED, SAVE_REFUSED = 1, 0, -1
SCENE = "#usda 1.0\ndef Xform \"Seed\"\n{\n}\n"


def write_config(path: Path, host: str, root: Path) -> Path:
    root.mkdir(parents=True)
    (root / "scene.usda").write_text(SCENE)
    root_url = root.as_uri() + "/"
    path.write_text(
        "[ovstorage]\n"
        "root = \"alias\"\n\n"
        "[ovstorage.layers.alias]\n"
        "inner = \"file\"\n\n"
        "[[ovstorage.layers.alias.aliases]]\n"
        f"from = \"http://{host}/\"\n"
        f"to = \"{root_url}\"\n\n"
        "[ovstorage.layers.file]\n\n"
        "[[ovstorage.connections]]\n"
        "backend_kind = \"file\"\n"
        f"config = {{ root = \"{root_url}\" }}\n")
    return path


@unittest.skipUnless(__name__ == "__main__", "run through the python_default_storage_writes CTest")
class DefaultStorageWritesTest(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="ovs-py-default-writes-"))
        self.addCleanup(shutil.rmtree, self.scratch, ignore_errors=True)
        self.main_root = self.scratch / "main-root"
        self.other_root = self.scratch / "other-root"
        self.main = resolver.Storage(write_config(self.scratch / "main.toml", "main.invalid", self.main_root),
            plugin_directory=ARGS.ovstorage_plugins)
        self.other = resolver.Storage(write_config(self.scratch / "other.toml", "other.invalid", self.other_root),
            plugin_directory=ARGS.ovstorage_plugins)

        def cleanup():
            resolver.clear_default_storage()
            self.other.close()
            self.main.close()

        self.addCleanup(cleanup)

    def edit(self, host, prim):
        return probe.ovs_test_open_define_save(f"http://{host}/scene.usda".encode(), prim.encode())

    def scene(self, root):
        return (root / "scene.usda").read_text()

    def test_00_scope_warning_once(self):
        # Runs first: observe the real native warning, not Python's filters.
        count = probe.ovs_test_default_scope_warning_count
        self.assertEqual(count(), 0)
        resolver.set_default_storage(self.main)
        resolver.clear_default_storage()
        self.assertEqual(count(), 0, "canonical registration and clearing stay quiet")
        for scope in resolver.DefaultStorageScope:
            resolver.set_default_storage(self.main, scope)
            resolver.set_default_storage(self.main, scope=scope)
            self.assertEqual(count(), 1, "explicit scopes share one process-wide warning")
        resolver.clear_default_storage()
        resolver.set_default_storage(self.main)
        self.assertEqual(count(), 1, "canonical calls do not repeat the warning")

    def test_issue_example(self):
        resolver.set_default_storage(self.main)  # canonical registration serves unbound reads and writes
        # 1. Default storage: open, edit and save with nothing bound.
        self.assertEqual(self.edit("main.invalid", "FromDefault"), OK)
        # 2. Override for one operation: an explicit bind of a different storage.
        with self.other.bind():
            self.assertEqual(self.edit("other.invalid", "FromOther"), OK)
        self.assertIn("FromDefault", self.scene(self.main_root))
        self.assertNotIn("FromOther", self.scene(self.main_root))
        self.assertIn("FromOther", self.scene(self.other_root))
        self.assertNotIn("FromDefault", self.scene(self.other_root))

    def test_deprecated_scopes_are_ignored(self):
        for scope in resolver.DefaultStorageScope:
            with self.subTest(scope=scope):
                resolver.set_default_storage(self.main, scope=scope)
                prim = f"FromLegacy{int(scope)}"
                self.assertEqual(self.edit("main.invalid", prim), OK)
                self.assertIn(prim, self.scene(self.main_root))
                self.assertNotIn(prim, self.scene(self.other_root))
                # A binding still wins over every deprecated registration.
                with self.other.bind():
                    self.assertEqual(self.edit("other.invalid", prim), OK)
                self.assertIn(prim, self.scene(self.other_root))
        resolver.clear_default_storage()
        self.assertEqual(self.edit("main.invalid", "NoDefault"), OPEN_FAILED)

    def test_last_native_owner_releases_trace_callable(self):
        released = threading.Event()

        class Sink:
            def __call__(self, event):
                pass

        sink = Sink()
        weakref.finalize(sink, released.set)
        storage = resolver.Storage(self.scratch / "main.toml", plugin_directory=ARGS.ovstorage_plugins,
                                   trace_sink=sink)
        with storage.bind():
            storage.close()
            del sink
            self.assertFalse(released.is_set(), "the binding still owns the storage and its callback")
        self.assertTrue(released.wait(5), "the final native binding must release the Python callback")

    def test_stage_open_with_traces(self):
        events = []
        with resolver.Storage(self.scratch / "main.toml", plugin_directory=ARGS.ovstorage_plugins,
                              trace_sink=events.append) as storage:
            resolver.set_default_storage(storage)
            refs = []
            for index in range(16):
                name = f"child{index}.usda"
                (self.main_root / name).write_text(SCENE)
                refs.append(f'def "Ref{index}" (references = @{name}@</Seed>) {{}}')
            (self.main_root / "scene.usda").write_text("#usda 1.0\n" + "\n".join(refs))
            if (pxr_path / "pxr" / "Usd" / "__init__.py").is_file():
                # Exercise the actual bindings when the same SDK supplies
                # them. CTest bounds the call if a worker cannot take the GIL.
                from pxr import Usd
                stage = Usd.Stage.Open("http://main.invalid/scene.usda")
                self.assertEqual(len(list(stage.Traverse())), len(refs))
            else:
                self.assertEqual(self.edit("main.invalid", "AfterOpen"), OK)
            opened = {event.identifier for event in events if event.operation == "open_asset.end" and event.ok}
            self.assertEqual(opened, {"http://main.invalid/scene.usda"} |
                             {f"http://main.invalid/child{i}.usda" for i in range(len(refs))})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bootstrap", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--plugin-resources", type=Path, required=True)
    parser.add_argument("--package-root", type=Path, required=True)
    parser.add_argument("--usd-sdk", type=Path, required=True)
    parser.add_argument("--ovstorage-plugins", type=Path, required=True)
    ARGS = parser.parse_args()

    # Stage the source wrapper and its native bootstrap, as test_write_message.py does.
    package = ARGS.package_root / "ovstorage_usd_resolver_kit_25_11"
    library_directory = package / "lib"
    library_directory.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().parents[2] / "python" / "ovstorage_usd_resolver_kit_25_11"
    for module in source.glob("*.py"):
        shutil.copy2(module, package / module.name)
    shutil.copy2(ARGS.bootstrap, library_directory / ARGS.bootstrap.name)
    shutil.copytree(ARGS.plugin_resources, package / "plugin", dirs_exist_ok=True)
    dll_directories = []
    if os.name == "nt":
        for directory in (ARGS.bootstrap.parent, ARGS.usd_sdk / "lib",
                          ARGS.usd_sdk / "bin", ARGS.usd_sdk / "plugin" / "usd"):
            if directory.is_dir():
                dll_directories.append(os.add_dll_directory(str(directory)))
    sys.path.insert(0, str(ARGS.package_root))
    import ovstorage_usd_resolver_kit_25_11 as resolver

    # Only import pxr modules from the selected SDK.
    pxr_path = ARGS.usd_sdk / "lib" / "python"
    if (pxr_path / "pxr" / "Usd" / "__init__.py").is_file():
        sys.path.insert(0, str(pxr_path))
    resolver.register_plugin()
    probe = ctypes.CDLL(str(ARGS.probe))
    probe.ovs_test_open_define_save.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    probe.ovs_test_open_define_save.restype = ctypes.c_int
    probe.ovs_test_default_scope_warning_count.argtypes = []
    probe.ovs_test_default_scope_warning_count.restype = ctypes.c_int
    unittest.main(argv=[sys.argv[0]], verbosity=2)
