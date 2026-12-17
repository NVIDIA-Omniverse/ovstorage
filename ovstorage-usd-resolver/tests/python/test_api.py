# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Test Python ownership and error paths without loading an SDK or providers."""
import builtins
import ctypes
import gc
import inspect
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock, patch
import warnings
import weakref

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "support"))
import binary_identity_fixtures as fixtures  # noqa: E402


def load_resolver():
    source = Path(__file__).resolve().parents[2] / "python/ovstorage_usd_resolver_kit_25_11/__init__.py"
    # Load it as a package so its relative imports resolve beside it.
    spec = importlib.util.spec_from_file_location("resolver_api_test", source,
                                                  submodule_search_locations=[str(source.parent)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class StorageApiTests(unittest.TestCase):
    def setUp(self):
        self.resolver = load_resolver()
        self.events = []
        self.leases = 0
        self.api = Mock()
        self.api.ovs_python_register.side_effect = self.register
        self.api.ovs_python_storage_adopt.side_effect = self.adopt
        self.api.ovs_python_storage_release_stack.side_effect = self.release_stack
        self.api.ovs_python_wait_released_trace.return_value = None
        self.api.ovs_python_storage_create.return_value = 101
        self.api.ovs_python_bind.return_value = 202
        self.api.ovs_python_unbind.return_value = 1
        self.api.ovs_python_set_default_storage.return_value = 1
        self.api.ovs_python_set_default_storage_unscoped.return_value = 1
        self.api.ovs_python_set_local_form_routing.return_value = 1
        self.api.ovs_python_set_default_search_path.return_value = 1
        self.api.ovs_python_set_write_message.return_value = 1
        self.api.ovs_python_clear_write_message.return_value = 1
        self.api.ovs_python_set_gil_release.return_value = 1
        self.resolver._api = self.api
        self.stack = Mock()
        self.stack.export_handle.side_effect = self.export
        self.handle = 101
        self.consumed = True
        self.message = b""
        self.producer = types.ModuleType("ovstorage")
        self.native = types.ModuleType("ovstorage.ovstorage")
        self.producer.ovstorage = self.native
        self.producer.LayerBase = Mock()
        self.producer.LayerBase.import_handle.side_effect = lambda address: self.events.append(("import", address))
        self.native._free_exported_handle = Mock(side_effect=lambda address: self.events.append(("free", address)))
        self.modules = patch.dict(sys.modules, {"ovstorage": self.producer, "ovstorage.ovstorage": self.native})
        self.modules.start()
        self.addCleanup(self.modules.stop)

    def register(self, *args):
        self.events.append("register")
        return 1

    def export(self):
        self.events.append("export")
        return 1234

    def adopt(self, address, verify, trace, data, consumed, error, size):
        self.adopt_trace = trace
        self.adopt_token = data
        self.events.append(("adopt", address, verify))
        ctypes.cast(consumed, ctypes.POINTER(ctypes.c_int))[0] = int(self.consumed)
        error.value = self.message
        return self.handle

    def release_stack(self, handle, leases, error, size):
        self.events.append(("release", handle))
        if leases is not None:
            ctypes.cast(leases, ctypes.POINTER(ctypes.c_int))[0] = self.leases
        return 1

    def test_adopted_storage_binds_and_closes_once(self):
        storage = self.resolver.Storage.from_stack(self.stack, verify_existence=True)
        self.assertEqual(self.events, ["register", "export", ("adopt", 1234, 1), ("free", 1234)])
        self.assertIsNone(self.adopt_trace)
        self.assertIsNone(self.adopt_token)
        self.producer.LayerBase.import_handle.assert_not_called()
        self.api.ovs_python_storage_destroy.side_effect = lambda handle: self.events.append(("destroy", handle))
        with storage as entered:
            self.assertIs(entered, storage)
            with storage.bind() as bound:
                self.assertIs(bound, storage)
                storage.close()
                self.assertEqual(self.events[-2:], [("release", 101), ("destroy", 101)])
                self.api.ovs_python_unbind.assert_not_called()
        storage.close()
        self.api.ovs_python_bind.assert_called_once()
        self.assertEqual(self.api.ovs_python_bind.call_args.args[0], 101)
        self.assertEqual(self.api.ovs_python_unbind.call_args.args[0], 202)
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)
        self.api.ovs_python_storage_release_stack.assert_called_once()
        with self.assertRaisesRegex(RuntimeError, "storage is closed"):
            with storage.bind():
                pass

    def test_release_stack_routes_to_native_and_keeps_owner(self):
        storage = self.resolver.Storage.from_stack(self.stack)
        self.leases = 2
        self.assertEqual(storage.release_stack(), 2)
        self.api.ovs_python_storage_release_stack.assert_called_once()
        self.assertEqual(self.api.ovs_python_storage_release_stack.call_args.args[0], 101)
        self.assertEqual(self.events[-1], ("release", 101))
        self.api.ovs_python_storage_destroy.assert_not_called()
        with storage.bind():
            pass
        self.api.ovs_python_bind.assert_called_once()
        self.assertEqual(self.api.ovs_python_bind.call_args.args[0], 101)
        self.assertEqual(storage.release_stack(), 2)
        self.assertEqual(self.api.ovs_python_storage_release_stack.call_count, 2)
        self.assertEqual(self.events[-2:], [("release", 101), ("release", 101)])
        self.api.ovs_python_storage_destroy.assert_not_called()
        storage.close()
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)
        with self.assertRaisesRegex(RuntimeError, "^storage is closed$"):
            storage.release_stack()
        self.assertEqual(self.api.ovs_python_storage_release_stack.call_count, 3)

    def test_release_stack_and_close_preserve_owner_on_error(self):
        def reject(handle, leases, error, size):
            error.value = b"release failed"
            return 0

        self.api.ovs_python_storage_release_stack.side_effect = reject
        with self.resolver.Storage.from_stack(self.stack) as storage:
            with self.assertRaisesRegex(RuntimeError, "^release failed$"):
                storage.release_stack()
            with self.assertRaisesRegex(RuntimeError, "^release failed$"):
                storage.close()
            self.api.ovs_python_storage_destroy.assert_not_called()
            with storage.bind():
                pass
            self.api.ovs_python_bind.assert_called_once()
            self.assertEqual(self.api.ovs_python_bind.call_args.args[0], 101)
            self.api.ovs_python_storage_release_stack.side_effect = self.release_stack
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)

    def test_close_after_exit_finalization_skips_destroyed_handle(self):
        storage = self.resolver.Storage.from_stack(self.stack)
        storage._finalizer()
        storage.close()
        self.api.ovs_python_storage_release_stack.assert_not_called()
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)

    def test_close_cancels_after_finalizer_claims_live_handle(self):
        storage = self.resolver.Storage.from_stack(self.stack)
        claimed = threading.Event()
        _, destroy, args, kwargs = storage._finalizer.detach()

        def finalize():
            claimed.set()
            destroy(*args, **kwargs)

        storage._finalizer = weakref.finalize(storage, finalize)
        worker = threading.Thread(target=storage._finalizer, daemon=True)
        try:
            with storage._lock:
                worker.start()
                self.assertTrue(claimed.wait(5), "finalizer did not claim the live handle")
                storage.close()
                self.api.ovs_python_storage_release_stack.assert_called_once()
                self.api.ovs_python_storage_destroy.assert_not_called()
        finally:
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)

    def test_unclosed_adopted_storage_is_finalized(self):
        storage = self.resolver.Storage.from_stack(self.stack)
        reference = weakref.ref(storage)
        del storage
        gc.collect()
        self.assertIsNone(reference())
        self.api.ovs_python_storage_release_stack.assert_not_called()
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)

    def test_rejections_release_once_with_correct_ownership(self):
        self.handle = None
        for consumed in (False, True):
            with self.subTest(consumed=consumed):
                self.events.clear()
                self.native._free_exported_handle.reset_mock()
                self.consumed = consumed
                self.message = b"adoption rejected"
                with self.assertRaisesRegex(RuntimeError, "^adoption rejected$"):
                    self.resolver.Storage.from_stack(self.stack)
                expected = ["register", "export", ("adopt", 1234, 0)]
                if not consumed:
                    expected.append(("import", 1234))
                self.assertEqual(self.events, expected + [("free", 1234)])
                self.native._free_exported_handle.assert_called_once_with(1234)
        self.api.ovs_python_storage_destroy.assert_not_called()

    def test_failure_diagnostics_decode_and_have_fallback(self):
        self.handle = None
        for message, expected in ((b"", "resolver operation failed"), (b"bad \xff ABI", "bad \ufffd ABI")):
            with self.subTest(message=message):
                self.message = message
                with self.assertRaisesRegex(RuntimeError, expected):
                    self.resolver.Storage.from_stack(self.stack)

    def test_exception_before_adoption_returns_pair_and_frees_box(self):
        class InvalidOption:
            def __bool__(self):
                raise ValueError("invalid option")

        with self.assertRaisesRegex(ValueError, "invalid option"):
            self.resolver.Storage.from_stack(self.stack, verify_existence=InvalidOption())
        self.assertEqual(self.events, ["register", "export", ("import", 1234), ("free", 1234)])
        self.api.ovs_python_storage_adopt.assert_not_called()

    def test_box_is_freed_even_if_return_to_producer_raises(self):
        self.handle = None
        self.consumed = False
        self.producer.LayerBase.import_handle.side_effect = RuntimeError("import failed")
        with self.assertRaisesRegex(RuntimeError, "import failed"):
            self.resolver.Storage.from_stack(self.stack)
        self.native._free_exported_handle.assert_called_once_with(1234)

    def test_storage_is_destroyed_if_box_release_raises(self):
        self.native._free_exported_handle.side_effect = RuntimeError("free failed")
        with self.assertRaisesRegex(RuntimeError, "free failed"):
            self.resolver.Storage.from_stack(self.stack)
        self.native._free_exported_handle.assert_called_once_with(1234)
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)

    def test_subclass_allocation_failure_destroys_adopted_storage(self):
        class BrokenStorage(self.resolver.Storage):
            def __new__(cls):
                raise ValueError("allocation failed")

        with self.assertRaisesRegex(ValueError, "allocation failed"):
            BrokenStorage.from_stack(self.stack)
        self.native._free_exported_handle.assert_called_once_with(1234)
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)

    def test_from_stack_preserves_subclass_without_calling_constructor(self):
        class AdoptedStorage(self.resolver.Storage):
            def __init__(self):
                raise AssertionError("configuration constructor called")

        with AdoptedStorage.from_stack(self.stack) as storage:
            self.assertIsInstance(storage, AdoptedStorage)

    def test_invalid_export_does_not_reach_native_adoption(self):
        capsule_new = ctypes.pythonapi.PyCapsule_New
        capsule_new.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
        capsule_new.restype = ctypes.py_object
        capsule = capsule_new(1234, None, None)
        for address, exception in ((capsule, TypeError), (ctypes.c_void_p(1234), TypeError), (0, RuntimeError)):
            with self.subTest(address=address):
                self.stack.export_handle.side_effect = None
                self.stack.export_handle.return_value = address
                with self.assertRaises(exception):
                    self.resolver.Storage.from_stack(self.stack)
        self.api.ovs_python_storage_adopt.assert_not_called()
        self.native._free_exported_handle.assert_not_called()

    def test_registration_failure_precedes_export(self):
        self.api.ovs_python_register.side_effect = RuntimeError("registration failed")
        with self.assertRaisesRegex(RuntimeError, "registration failed"):
            self.resolver.Storage.from_stack(self.stack)
        self.stack.export_handle.assert_not_called()

    def test_configuration_constructor_retains_signature_and_arguments(self):
        self.assertEqual(str(inspect.signature(self.resolver.Storage.__init__)),
            "(self, config_path, *, plugin_directory=None, verify_existence=False, usd_sdk_root=None, trace_sink=None)")
        with self.resolver.Storage("config.toml", plugin_directory="plugins", verify_existence=True):
            args = self.api.ovs_python_storage_create.call_args.args
            self.assertEqual(args[:3], (str(Path("config.toml").resolve()).encode(),
                str(Path("plugins").resolve()).encode(), 1))
            self.assertEqual(args[3:5], (None, None))
        self.api.ovs_python_storage_destroy.assert_called_once_with(101)
        self.stack.export_handle.assert_not_called()

    def test_trace_sink_receives_decoded_events_and_survives_close(self):
        self.assertIn("TraceEvent", self.resolver.__all__)
        for constructor in ("from_stack", "config"):
            with self.subTest(constructor=constructor):
                events = []
                if constructor == "from_stack":
                    storage = self.resolver.Storage.from_stack(self.stack, trace_sink=events.append)
                    trace, data = self.adopt_trace, self.adopt_token
                else:
                    storage = self.resolver.Storage("config.toml", trace_sink=events.append)
                    trace, data = self.api.ovs_python_storage_create.call_args.args[3:5]
                self.assertIs(trace, self.resolver._forward_trace)
                trace(data, b"open_asset.end", b"s3://bucket/caf\xc3\xa9", b"not_found",
                      b"missing \xff object", None)
                self.assertEqual(len(events), 1)
                event = events[0]
                self.assertIsInstance(event, self.resolver.TraceEvent)
                self.assertEqual((event.operation, event.identifier, event.code, event.status_message, event.message),
                    ("open_asset.end", "s3://bucket/café", "not_found", "missing \ufffd object", ""))
                self.assertFalse(event.ok)

                storage.close()
                del storage
                self.assertIn(data, self.resolver._trace_sinks)
                trace(data, b"stat.end", b"s3://bucket/scene.usda", b"success", None, b"cached")
                self.assertEqual(len(events), 2)
                self.assertTrue(events[1].ok)
                self.assertEqual(events[1].message, "cached")

    def test_failed_storage_creation_releases_its_trace_sink(self):
        self.api.ovs_python_storage_create.return_value = None
        self.handle = None
        for constructor in (lambda sink: self.resolver.Storage("config.toml", trace_sink=sink),
                            lambda sink: self.resolver.Storage.from_stack(self.stack, trace_sink=sink)):
            with self.assertRaises(RuntimeError):
                constructor(self.events.append)
            self.assertEqual(self.resolver._trace_sinks, {})

    def test_trace_sink_argument_accepts_none_as_a_native_null_pointer(self):
        trace_type = self.resolver._TRACE_SINK_TYPE
        has_callback = ctypes.CFUNCTYPE(ctypes.c_bool, trace_type)(bool)
        self.assertFalse(has_callback(None))
        self.assertTrue(has_callback(self.resolver._forward_trace))

    def test_invalid_trace_sink_is_rejected_before_registration_or_export(self):
        with patch.object(self.resolver, "_native") as native:
            with self.assertRaisesRegex(TypeError, "^trace_sink must be callable$"):
                self.resolver.Storage.from_stack(self.stack, trace_sink=1)
            with self.assertRaisesRegex(TypeError, "^trace_sink must be callable$"):
                self.resolver.Storage("config.toml", trace_sink=1)
            native.assert_not_called()
        self.stack.export_handle.assert_not_called()
        self.api.ovs_python_register.assert_not_called()
        self.api.ovs_python_storage_create.assert_not_called()

    def test_default_routes_to_native_and_rejects_closed_storage(self):
        self.assertIn("set_default_storage", self.resolver.__all__)
        self.assertIn("clear_default_storage", self.resolver.__all__)
        unscoped = self.api.ovs_python_set_default_storage_unscoped
        legacy = self.api.ovs_python_set_default_storage
        with self.resolver.Storage.from_stack(self.stack) as storage:
            with warnings.catch_warnings(record=True) as emitted:
                warnings.simplefilter("always")
                self.resolver.set_default_storage(storage)
            self.assertEqual([str(entry.message) for entry in emitted], [])
        self.assertEqual(unscoped.call_count, 1)
        self.assertEqual(unscoped.call_args.args[:1], (101,))
        # The canonical call never reaches the deprecated scoped entry point.
        legacy.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "^storage is closed$"):
            self.resolver.set_default_storage(storage)
        self.assertEqual(unscoped.call_count, 1)
        self.resolver.clear_default_storage()
        self.assertEqual(unscoped.call_args.args[:1], (None,))
        self.assertEqual(unscoped.call_count, 2)
        legacy.assert_not_called()

    def test_explicit_scope_is_ignored_and_reaches_the_legacy_native_entry_point(self):
        unscoped = self.api.ovs_python_set_default_storage_unscoped
        legacy = self.api.ovs_python_set_default_storage
        scope = self.resolver.DefaultStorageScope
        # Every value is ignored, including out-of-range ints and objects that
        # are not enumerators at all: the single default serves all unbound
        # calls regardless, and no input is refused.
        values = (*scope, 1, 3, -1, 255, "CONTEXTS_ONLY", None, 4.5, object())
        reachedLegacy = 0
        for value in values:
            with self.subTest(value=value):
                unscoped.reset_mock()
                legacy.reset_mock()
                with warnings.catch_warnings(record=True) as emitted:
                    warnings.simplefilter("always")
                    with self.resolver.Storage.from_stack(self.stack) as storage:
                        self.resolver.set_default_storage(storage, value)
                        self.resolver.set_default_storage(storage, scope=value)
                self.assertEqual([str(entry.message) for entry in emitted], [])
                self.assertEqual(legacy.call_count, 2)
                # Only 0 goes to native, solely to reach the entry point that
                # emits the process-wide TF_WARN; the value itself is discarded.
                self.assertEqual([call.args[:2] for call in legacy.call_args_list], [(101, 0), (101, 0)])
                unscoped.assert_not_called()
                reachedLegacy += legacy.call_count
        # Nothing is refused in Python: every one of the values above, and the
        # keyword form, reaches the legacy entry point rather than raising.
        self.assertEqual(reachedLegacy, 2 * len(values))

    def test_deprecated_scope_surface_is_preserved(self):
        scope = self.resolver.DefaultStorageScope
        self.assertIn("DefaultStorageScope", self.resolver.__all__)
        self.assertEqual([int(s) for s in (scope.CONTEXTS_ONLY, scope.CONTEXTS_AND_UNBOUND_READS,
            scope.CONTEXTS_AND_UNBOUND_CALLS)], [0, 1, 2])
        for text in ("deprecated", "ignored", "tf_warn", "2.0.0"):
            self.assertIn(text, scope.__doc__.lower())
            self.assertIn(text, self.resolver.set_default_storage.__doc__.lower())

    def test_default_native_errors_are_reported(self):
        def reject(*arguments):
            arguments[-2].value = b"default failed"
            return 0

        self.api.ovs_python_set_default_storage_unscoped.side_effect = reject
        with self.resolver.Storage.from_stack(self.stack) as storage:
            with self.assertRaisesRegex(RuntimeError, "default failed"):
                self.resolver.set_default_storage(storage)
            with self.assertRaisesRegex(RuntimeError, "default failed"):
                self.resolver.clear_default_storage()
        self.api.ovs_python_set_default_storage_unscoped.side_effect = None
        self.api.ovs_python_set_default_storage.side_effect = reject
        with self.resolver.Storage.from_stack(self.stack) as storage:
            with self.assertRaisesRegex(RuntimeError, "default failed"):
                self.resolver.set_default_storage(storage, self.resolver.DefaultStorageScope.CONTEXTS_ONLY)

    def test_clear_before_loading_preserves_explicit_sdk_selection(self):
        self.resolver._api = None
        with patch.object(self.resolver.ctypes, "CDLL", side_effect=OSError("no loader environment")) as loader:
            self.resolver.clear_default_storage()
            self.resolver.clear_default_storage()
            self.resolver.clear_write_message()
            self.resolver.clear_write_message()
        loader.assert_not_called()
        self.assertIsNone(self.resolver._api)
        self.assertIsNone(self.resolver._selected_sdk_root)
        self.api.ovs_python_set_default_storage.assert_not_called()
        self.api.ovs_python_set_default_storage_unscoped.assert_not_called()
        self.api.ovs_python_clear_write_message.assert_not_called()

        library = fixtures.elf(bytes(20), b"debug sections")
        sdk = self.sdk_with(library)
        self.register_with_sdk(sdk, "gnu-build-id:" + "00" * 20)
        self.assertIs(self.resolver._api, self.api)
        self.assertEqual(self.resolver._selected_sdk_root, sdk)
        self.api.ovs_python_register.assert_called_once()

    def sdk_with(self, library):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        sdk = Path(temp.name).resolve()
        (sdk / "lib").mkdir()
        (sdk / "lib" / ("ov_25.11usd_ms.dll" if os.name == "nt" else "libov_25.11usd_ms.so")).write_bytes(library)
        return sdk

    def register_with_sdk(self, sdk, recorded, sha256="0" * 64):
        self.resolver._api = None
        metadata = json.dumps({"openusd": {"build_id": recorded}, "openusd_library_sha256": sha256})
        self.api.ovs_python_abi_version.return_value = 10
        with (patch.object(Path, "read_text", return_value=metadata),
              patch.object(self.resolver.atexit, "register"),
              patch.object(self.resolver.ctypes, "CDLL", return_value=self.api),
              patch.object(self.resolver.sys, "platform", "linux"),
              patch.object(self.resolver.os, "add_dll_directory", create=True)):
            self.resolver.register_plugin(usd_sdk_root=sdk)

    def test_supplied_sdk_is_checked_by_build_identity(self):
        # A stripped (ELF) or signed (PE) copy of the recorded build is accepted.
        unsigned = fixtures.pe(None, payload=b"code")
        checksum, security = fixtures.pe_header_fields()
        authenticode = hashlib.sha256(unsigned[:checksum] + unsigned[checksum + 4:security]
                                      + unsigned[security + 8:]).hexdigest()
        for library, recorded in (
                (fixtures.elf(b"\x11" * 20), "gnu-build-id:" + "11" * 20),
                (fixtures.pe(bytes(range(16)), 3, certificate=b"signature"),
                 "pe-pdb:03020100050407060809" + "0a0b0c0d0e0f3"),
                (fixtures.pe(None, payload=b"code", checksum=0x5A17, certificate=b"signature"),
                 "pe-authenticode-sha256:" + authenticode)):
            # A matching identity is enough; the library is not hashed.
            with (self.subTest(recorded=recorded),
                  patch.object(self.resolver._build_identity, "_sha256", side_effect=AssertionError("hashed"))):
                self.register_with_sdk(self.sdk_with(library), recorded)
                self.assertIs(self.resolver._api, self.api)
        # A wheel whose CMake recorded the file SHA-256 (CMake older than 3.24
        # reads no Authenticode hash) accepts the build-time file's exact bytes,
        # and refuses a signed copy it cannot tell from another build.
        self.register_with_sdk(self.sdk_with(unsigned), "sha256:" + hashlib.sha256(unsigned).hexdigest(),
                               sha256=hashlib.sha256(unsigned).hexdigest())
        self.assertIs(self.resolver._api, self.api)
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            self.register_with_sdk(self.sdk_with(fixtures.pe(None, payload=b"code", certificate=b"signature")),
                                   "sha256:" + hashlib.sha256(unsigned).hexdigest(),
                                   sha256=hashlib.sha256(unsigned).hexdigest())
        # A different build is refused before USD is loaded.
        sdk = self.sdk_with(fixtures.elf(b"\x22" * 20))
        with patch.object(self.resolver.ctypes, "CDLL") as loader:
            self.resolver._api = None
            metadata = json.dumps({"openusd": {"build_id": "gnu-build-id:" + "11" * 20},
                                   "openusd_library_sha256": "0" * 64})
            with (patch.object(Path, "read_text", return_value=metadata),
                  patch.object(self.resolver.sys, "platform", "linux"),
                  patch.object(self.resolver.os, "add_dll_directory", create=True),
                  self.assertRaisesRegex(RuntimeError, "gnu-build-id:2222.*does not match.*gnu-build-id:1111")):
                self.resolver.register_plugin(usd_sdk_root=sdk)
            loader.assert_not_called()
        self.assertIsNone(self.resolver._api)

    def test_supplied_sdk_without_identity_falls_back_to_sha256(self):
        library = b"test USD library"
        digest = hashlib.sha256(library).hexdigest()
        with self.assertWarnsRegex(UserWarning, "no build identity.*file SHA-256"):
            self.register_with_sdk(self.sdk_with(library), "sha256:" + digest)
        self.assertIs(self.resolver._api, self.api)
        self.resolver._api = None
        with (self.assertWarnsRegex(UserWarning, "no build identity"),
              self.assertRaisesRegex(RuntimeError, "does not match")):
            self.register_with_sdk(self.sdk_with(library + b"!"), "sha256:" + digest)

    def test_write_message_routes_utf8_and_empty_to_native(self):
        self.assertIn("set_write_message", self.resolver.__all__)
        self.assertIn("clear_write_message", self.resolver.__all__)
        for message in ("m1", "checkpoint café \U0001f30d", ""):
            with self.subTest(message=message):
                self.api.ovs_python_set_write_message.reset_mock()
                self.assertIsNone(self.resolver.set_write_message(message))
                self.api.ovs_python_set_write_message.assert_called_once()
                args = self.api.ovs_python_set_write_message.call_args.args
                self.assertEqual(args[0], message.encode("utf-8"))
                self.assertEqual(len(args), 3)
                self.assertEqual(args[2], ctypes.sizeof(args[1]))
        self.assertIsNone(self.resolver.clear_write_message())
        self.api.ovs_python_clear_write_message.assert_called_once()
        args = self.api.ovs_python_clear_write_message.call_args.args
        self.assertEqual(len(args), 2)
        self.assertEqual(args[1], ctypes.sizeof(args[0]))

    def test_set_write_message_loads_native_library(self):
        self.resolver._api = None
        self.api.ovs_python_abi_version.return_value = 10
        with (patch.object(self.resolver.atexit, "register"),
              patch.object(self.resolver.ctypes, "CDLL", return_value=self.api) as loader,
              patch.object(self.resolver.sys, "platform", "linux"),
              patch.object(self.resolver.os, "add_dll_directory", create=True)):
            self.resolver.set_write_message("m1")
        loader.assert_called_once()
        self.assertIs(self.resolver._api, self.api)
        self.api.ovs_python_set_write_message.assert_called_once()
        self.assertEqual(self.api.ovs_python_set_write_message.call_args.args[0], b"m1")

    def test_write_message_native_errors_are_reported(self):
        def reject(*args):
            args[-2].value = b"write message failed"
            return 0

        self.api.ovs_python_set_write_message.side_effect = reject
        self.api.ovs_python_clear_write_message.side_effect = reject
        with self.assertRaisesRegex(RuntimeError, "^write message failed$"):
            self.resolver.set_write_message("m1")
        with self.assertRaisesRegex(RuntimeError, "^write message failed$"):
            self.resolver.clear_write_message()

    def test_invalid_write_message_is_rejected_before_native_access(self):
        with patch.object(self.resolver, "_native") as native:
            for message, exception in ((None, TypeError), (123, TypeError),
                    (b"m1", TypeError), ("\0", ValueError), ("m1\0m2", ValueError)):
                with self.subTest(message=message):
                    with self.assertRaises(exception):
                        self.resolver.set_write_message(message)
            native.assert_not_called()
        self.api.ovs_python_set_write_message.assert_not_called()

    def test_local_form_routing_loads_native_and_forwards_each_choice(self):
        self.assertIn("LocalFormRouting", self.resolver.__all__)
        self.assertIn("set_local_form_routing", self.resolver.__all__)
        routing = self.resolver.LocalFormRouting
        self.assertEqual((routing.ROUTE.value, routing.KEEP_LOCAL.value), (0, 1))
        self.resolver._api = None
        self.api.ovs_python_abi_version.return_value = 10
        setter = self.api.ovs_python_set_local_form_routing
        with (patch.object(self.resolver.atexit, "register"),
              patch.object(self.resolver.ctypes, "CDLL", return_value=self.api) as loader,
              patch.object(self.resolver.sys, "platform", "linux"),
              patch.object(self.resolver.os, "add_dll_directory", create=True)):
            self.assertIsNone(self.resolver.set_local_form_routing(routing.KEEP_LOCAL))
            self.assertIsNone(self.resolver.set_local_form_routing(0))
        loader.assert_called_once()
        self.assertEqual([call.args[0] for call in setter.call_args_list], [1, 0])

    def test_invalid_routing_is_rejected_before_native_access(self):
        with patch.object(self.resolver, "_native") as native:
            with self.assertRaises(ValueError):
                self.resolver.set_local_form_routing(5)
            native.assert_not_called()

    def test_local_form_routing_reports_native_rejection(self):
        def reject(routing, error, size):
            error.value = b"late local-form routing choice: local forms stay local"
            return 0

        self.api.ovs_python_set_local_form_routing.side_effect = reject
        with self.assertRaisesRegex(RuntimeError, "^late local-form routing choice: local forms stay local$"):
            self.resolver.set_local_form_routing(self.resolver.LocalFormRouting.ROUTE)

    def test_default_search_path_forwards_verbatim_utf8_entries_and_count(self):
        self.assertIn("set_default_search_path", self.resolver.__all__)
        entries = ["./café", Path("assets") / "mdl", "omniverse://host/mdl"]
        setter = self.api.ovs_python_set_default_search_path
        self.assertIsNone(self.resolver.set_default_search_path(iter(entries)))
        paths, count, error, size = setter.call_args.args
        self.assertEqual(count, 3)
        self.assertEqual(paths[:], [str(entry).encode("utf-8") for entry in entries])
        self.assertEqual(size, ctypes.sizeof(error))

        self.assertIsNone(self.resolver.set_default_search_path([]))
        paths, count, error, size = setter.call_args.args
        self.assertEqual(count, 0)
        self.assertEqual(paths[:], [])

    def test_invalid_search_path_entries_are_rejected_before_native_access(self):
        with patch.object(self.resolver, "_native") as native:
            for path in ("assets", b"assets", Path("assets")):
                with self.subTest(path=path), self.assertRaisesRegex(TypeError, "pass an iterable of directories"):
                    self.resolver.set_default_search_path(path)
            for entry, exception in ((None, TypeError), (42, TypeError), (b"dir", TypeError), ("a\0b", ValueError)):
                with self.subTest(entry=entry), self.assertRaises(exception):
                    self.resolver.set_default_search_path(["valid", entry])
            native.assert_not_called()

    def test_default_search_path_reports_native_rejection(self):
        def reject(paths, count, error, size):
            error.value = b"search path entry is not supported"
            return 0

        self.api.ovs_python_set_default_search_path.side_effect = reject
        with self.assertRaisesRegex(RuntimeError, "^search path entry is not supported$"):
            self.resolver.set_default_search_path([""])

    def test_native_requires_abi_ten_and_declares_new_signatures(self):
        self.resolver._api = None
        with (patch.object(self.resolver.atexit, "register") as register_exit,
              patch.object(self.resolver.ctypes, "CDLL", return_value=self.api),
              patch.object(self.resolver.sys, "platform", "linux"),
              patch.object(self.resolver.os, "add_dll_directory", create=True)):
            for version in (3, 4, 5, 6, 7, 8, 9, 11):
                self.api.ovs_python_abi_version.return_value = version
                with self.assertRaisesRegex(RuntimeError, "ABI mismatch"):
                    self.resolver._native()
                self.assertIsNone(self.resolver._api)
            register_exit.assert_not_called()
            self.api.ovs_python_abi_version.return_value = 10
            self.assertIs(self.resolver._native(), self.api)
            self.assertIs(self.resolver._native(), self.api)
            register_exit.assert_called_once_with(self.resolver._quiesce_traces, self.api)
        self.assertEqual(self.api.ovs_python_wait_released_trace.argtypes, [])
        self.assertIs(self.api.ovs_python_wait_released_trace.restype, ctypes.c_void_p)
        self.assertEqual(self.api.ovs_python_quiesce_traces.argtypes, [])
        self.assertIsNone(self.api.ovs_python_quiesce_traces.restype)
        self.assertEqual(self.api.ovs_python_storage_create.argtypes,
            [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, self.resolver._TRACE_SINK_TYPE,
             ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_storage_create.restype, ctypes.c_void_p)
        self.assertEqual(self.api.ovs_python_storage_adopt.argtypes,
            [ctypes.c_void_p, ctypes.c_int, self.resolver._TRACE_SINK_TYPE, ctypes.c_void_p,
             ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_storage_adopt.restype, ctypes.c_void_p)
        self.assertEqual(self.api.ovs_python_storage_release_stack.argtypes,
            [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_storage_release_stack.restype, ctypes.c_int)
        self.assertEqual(self.api.ovs_python_set_default_storage.argtypes,
            [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_set_default_storage.restype, ctypes.c_int)
        self.assertEqual(self.api.ovs_python_set_default_storage_unscoped.argtypes,
            [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_set_default_storage_unscoped.restype, ctypes.c_int)
        self.assertEqual(self.api.ovs_python_set_local_form_routing.argtypes,
            [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_set_local_form_routing.restype, ctypes.c_int)
        self.assertEqual(self.api.ovs_python_set_default_search_path.argtypes,
            [ctypes.POINTER(ctypes.c_char_p), ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_set_default_search_path.restype, ctypes.c_int)
        self.assertEqual(self.api.ovs_python_set_write_message.argtypes,
            [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_set_write_message.restype, ctypes.c_int)
        self.assertEqual(self.api.ovs_python_clear_write_message.argtypes,
            [ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_clear_write_message.restype, ctypes.c_int)
        self.assertEqual(self.api.ovs_python_set_gil_release.argtypes,
            [ctypes.c_void_p] * 4 + [ctypes.c_char_p, ctypes.c_size_t])
        self.assertIs(self.api.ovs_python_set_gil_release.restype, ctypes.c_int)

    def test_native_installs_this_pythons_gil_release_once(self):
        # #315: a thread holding the GIL releases it while the resolver waits
        # for a stack whose worker threads may run Python.
        self.resolver._api = None
        self.api.ovs_python_abi_version.return_value = 10
        with (patch.object(self.resolver.atexit, "register"),
              patch.object(self.resolver.ctypes, "CDLL", return_value=self.api),
              patch.object(self.resolver.sys, "platform", "linux"),
              patch.object(self.resolver.os, "add_dll_directory", create=True)):
            self.assertIs(self.resolver._native(), self.api)
            self.assertIs(self.resolver._native(), self.api)
        setter = self.api.ovs_python_set_gil_release
        setter.assert_called_once()
        save, restore, current, owner = setter.call_args.args[:4]
        python = ctypes.pythonapi

        def address(name):
            return ctypes.cast(getattr(python, name), ctypes.c_void_p).value

        self.assertEqual((save, restore), (address("PyEval_SaveThread"), address("PyEval_RestoreThread")))
        getter = "PyThreadState_GetUnchecked" if hasattr(python, "PyThreadState_GetUnchecked") \
            else "_PyThreadState_UncheckedGet"
        self.assertEqual(current, address(getter))
        if sys.version_info < (3, 12):
            self.assertEqual(owner, address("PyGILState_GetThisThreadState"))
        else:
            self.assertIsNone(owner)

    def test_native_skips_gil_release_without_a_thread_state_getter(self):
        self.resolver._api = None
        self.api.ovs_python_abi_version.return_value = 10
        with (patch.object(self.resolver, "_gil_release_functions", return_value=None),
              patch.object(self.resolver.atexit, "register"),
              patch.object(self.resolver.ctypes, "CDLL", return_value=self.api),
              patch.object(self.resolver.sys, "platform", "linux"),
              patch.object(self.resolver.os, "add_dll_directory", create=True)):
            self.assertIs(self.resolver._native(), self.api)
        self.api.ovs_python_set_gil_release.assert_not_called()

    def test_native_reports_a_refused_gil_release(self):
        def reject(*args):
            args[-2].value = b"installing the GIL release failed"
            return 0

        self.resolver._api = None
        self.api.ovs_python_abi_version.return_value = 10
        self.api.ovs_python_set_gil_release.side_effect = reject
        with (patch.object(self.resolver.atexit, "register") as register_exit,
              patch.object(self.resolver.ctypes, "CDLL", return_value=self.api),
              patch.object(self.resolver.sys, "platform", "linux"),
              patch.object(self.resolver.os, "add_dll_directory", create=True)):
            with self.assertRaisesRegex(RuntimeError, "^installing the GIL release failed$"):
                self.resolver._native()
        self.assertIsNone(self.resolver._api)
        register_exit.assert_not_called()

    def test_package_import_is_inert(self):
        original_import = builtins.__import__

        def guarded_import(name, *args, **kwargs):
            if name == "ovstorage" or name.startswith("ovstorage."):
                raise AssertionError("import loaded ovstorage")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=guarded_import), patch.object(ctypes, "CDLL") as loader:
            module = load_resolver()
        self.assertIsNone(module._api)
        loader.assert_not_called()


if __name__ == "__main__":
    unittest.main()
