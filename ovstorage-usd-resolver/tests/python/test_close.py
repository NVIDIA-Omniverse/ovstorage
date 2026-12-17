# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Close a Python storage while a binding and two pending native calls retain it."""
import ctypes
import os
from pathlib import Path
import shutil
import sys
import traceback


def main(bootstrap, probe_path, resources, sdk):
    package_root = bootstrap.parent / "python-close"
    source = Path(__file__).resolve().parents[2] / "python" / "ovstorage_usd_resolver_kit_25_11"
    package = package_root / source.name
    (package / "lib").mkdir(parents=True, exist_ok=True)
    for module in source.glob("*.py"):
        shutil.copy2(module, package / module.name)
    shutil.copy2(bootstrap, package / "lib" / bootstrap.name)
    shutil.copytree(resources, package / "plugin", dirs_exist_ok=True)
    if os.name == "nt":
        dll_directories = [os.add_dll_directory(str(directory)) for directory in
                           (bootstrap.parent, sdk / "lib", sdk / "bin", sdk / "plugin" / "usd") if directory.is_dir()]
    sys.path.insert(0, str(package_root))
    import ovstorage_usd_resolver_kit_25_11 as resolver

    resolver.register_plugin()
    close_owner = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)

    @close_owner
    def close(handle):
        try:
            # The fixture adopted a native stack whose operations are now parked.
            storage = resolver.Storage.__new__(resolver.Storage)._attach(resolver._native(), handle)
            with storage.bind():
                storage.close()
            return 1
        except BaseException:
            traceback.print_exc()
            return 0

    probe = ctypes.CDLL(str(probe_path))
    probe.ovs_test_close_cancels_held_operations.argtypes = [close_owner]
    probe.ovs_test_close_cancels_held_operations.restype = ctypes.c_int
    if probe.ovs_test_close_cancels_held_operations(close) != 1:
        raise AssertionError("Storage.close() failed to cancel the pending operations")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
