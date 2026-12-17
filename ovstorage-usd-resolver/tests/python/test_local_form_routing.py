# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the wheel host's routing choice and search path through real USD resolution."""

import argparse
import ctypes
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest


@unittest.skipUnless(__name__ == "__main__", "run through the python_local_form_routing CTests with SDK paths")
class LocalFormRoutingTest(unittest.TestCase):
    def resolve(self, name):
        result = ctypes.create_string_buffer(32768)
        self.assertEqual(probe.ovs_test_resolve(name.encode("utf-8"), result, len(result)), 1)
        return result.value.decode("utf-8")

    def test_local_stage(self):
        routing = resolver.LocalFormRouting
        with tempfile.TemporaryDirectory() as scratch:
            mdl_dir = Path(scratch) / "mdl"
            try:
                if args.scenario == "default":
                    mdl_dir.mkdir()
                    resolver.set_default_search_path([mdl_dir])
                else:
                    resolver.set_local_form_routing(routing.KEEP_LOCAL)
                    resolver.set_local_form_routing(routing.ROUTE)

                self.assertEqual(probe.ovs_test_setup(scratch.encode("utf-8")), 1)
                file_route_seen = probe.ovs_test_open_local_stage()
                if args.scenario == "default":
                    self.assertEqual(file_route_seen, 0, "the default should compose without a file: query")
                    self.assertEqual(Path(self.resolve("OmniPBR.mdl")), mdl_dir / "OmniPBR.mdl")
                    with self.assertRaisesRegex(RuntimeError, "late local-form routing choice"):
                        resolver.set_local_form_routing(routing.ROUTE)
                    resolver.set_default_search_path([])
                    self.assertEqual(self.resolve("OmniPBR.mdl"), "")
                    with self.assertRaisesRegex(RuntimeError, "not supported"):
                        resolver.set_default_search_path(["http://x/?q=1"])
                    with self.assertRaises(ValueError):
                        resolver.set_local_form_routing(5)
                else:
                    self.assertEqual(file_route_seen, 1, "opting into Route should query the file: route")
                    with self.assertRaisesRegex(RuntimeError, "stay routed"):
                        resolver.set_local_form_routing(routing.KEEP_LOCAL)
            finally:
                probe.ovs_test_teardown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bootstrap", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--plugin-resources", type=Path, required=True)
    parser.add_argument("--package-root", type=Path, required=True)
    parser.add_argument("--usd-sdk", type=Path, required=True)
    parser.add_argument("--scenario", choices=("default", "route"), required=True)
    args = parser.parse_args()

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

    # Clearing the host search path should leave no inherited location for the MDL file.
    os.environ.pop("PXR_AR_DEFAULT_SEARCH_PATH", None)
    resolver.register_plugin()
    probe = ctypes.CDLL(str(args.probe))
    probe.ovs_test_setup.argtypes = [ctypes.c_char_p]
    probe.ovs_test_setup.restype = ctypes.c_int
    probe.ovs_test_open_local_stage.argtypes = []
    probe.ovs_test_open_local_stage.restype = ctypes.c_int
    probe.ovs_test_resolve.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_char), ctypes.c_size_t]
    probe.ovs_test_resolve.restype = ctypes.c_int
    probe.ovs_test_teardown.argtypes = []
    probe.ovs_test_teardown.restype = None
    unittest.main(argv=[sys.argv[0]], verbosity=2)
