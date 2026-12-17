# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Public Python API through ctypes and the real bootstrap to SdfLayer.Save."""

import argparse
import ctypes
import os
from pathlib import Path
import shutil
import sys
import unittest


@unittest.skipUnless(__name__ == "__main__", "run through the python_write_message CTest with SDK paths")
class WriteMessageTest(unittest.TestCase):
    def test_set_save_clear_and_empty(self):
        def save(expected):
            encoded = None if expected is None else expected.encode("utf-8")
            self.assertEqual(probe.ovs_test_save_write_message(encoded), 1,
                             f"save with expected checkpoint message {expected!r}")

        try:
            resolver.clear_write_message()
            save(None)
            message = "checkpoint from Python \u2713 \U0001f680"
            resolver.set_write_message(message)
            save(message)
            resolver.clear_write_message()
            save(None)
            # Reseed so empty-string clearing cannot pass as a no-op.
            resolver.set_write_message("before empty clear")
            save("before empty clear")
            resolver.set_write_message("")
            save(None)
        finally:
            resolver.clear_write_message()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bootstrap", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--plugin-resources", type=Path, required=True)
    parser.add_argument("--package-root", type=Path, required=True)
    parser.add_argument("--usd-sdk", type=Path, required=True)
    args = parser.parse_args()

    # Stage only the source wrapper and its native bootstrap in the build tree.
    # The normal package loader and ctypes signatures run without mocks or an
    # installed wheel; build RPATHs/the host SDK supply native dependencies.
    package = args.package_root / "ovstorage_usd_resolver_kit_25_11"
    library_directory = package / "lib"
    library_directory.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().parents[2] / "python" / "ovstorage_usd_resolver_kit_25_11"
    for module in source.glob("*.py"):
        shutil.copy2(module, package / module.name)
    shutil.copy2(args.bootstrap, library_directory / args.bootstrap.name)
    shutil.copytree(args.plugin_resources, package / "plugin", dirs_exist_ok=True)
    dll_directories = []
    if os.name == "nt":
        for directory in (args.bootstrap.parent, args.usd_sdk / "lib",
                          args.usd_sdk / "bin", args.usd_sdk / "plugin" / "usd"):
            if directory.is_dir():
                dll_directories.append(os.add_dll_directory(str(directory)))
    sys.path.insert(0, str(args.package_root))
    import ovstorage_usd_resolver_kit_25_11 as resolver

    resolver.register_plugin()
    probe = ctypes.CDLL(str(args.probe))
    probe.ovs_test_save_write_message.argtypes = [ctypes.c_char_p]
    probe.ovs_test_save_write_message.restype = ctypes.c_int
    unittest.main(argv=[sys.argv[0]], verbosity=2)
