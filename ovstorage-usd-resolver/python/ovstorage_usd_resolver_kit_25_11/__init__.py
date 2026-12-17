# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Configure and bind ovstorage for the matching host Kit OpenUSD runtime.

Import is inert. Call register_plugin() and, if overriding the default,
set_local_form_routing() before the host's first resolver use; select
OvStorageUsdPrimaryResolver as OpenUSD's preferred resolver. Register a
process default with set_default_storage(storage) to serve all unbound
calls, or enter Storage.bind() on each thread that selects another storage.
"""
from __future__ import annotations

import atexit
from contextlib import contextmanager
import ctypes
import enum
import itertools
import json
import os
from pathlib import Path
import sys
import threading
import typing
import warnings
import weakref

from . import _build_identity

__all__ = ["Storage", "TraceEvent", "DefaultStorageScope", "LocalFormRouting", "register_plugin",
           "plugin_resource_directory", "cli_path", "set_local_form_routing", "set_default_search_path",
           "set_default_storage", "clear_default_storage", "set_write_message", "clear_write_message"]


class TraceEvent(typing.NamedTuple):
    """A redacted resolver or storage trace event."""

    operation: str
    identifier: str
    code: str
    status_message: str
    message: str

    @property
    def ok(self) -> bool:
        return self.code == "success"


class DefaultStorageScope(enum.IntEnum):
    """Deprecated, ignored scope values; removal is scheduled for 2.0.0.

    The default always serves unbound reads and writes. Passing a scope to
    ``set_default_storage`` emits one native OpenUSD ``TF_WARN`` per process,
    shared with C++ and bootstrap calls. Omit the argument instead.
    """

    CONTEXTS_ONLY = 0
    CONTEXTS_AND_UNBOUND_READS = 1
    CONTEXTS_AND_UNBOUND_CALLS = 2


_SCOPE_OMITTED = object()


class LocalFormRouting(enum.IntEnum):
    """How the chained primary resolver handles local paths and file URLs."""

    # LocalFormRouting::Route lets storage routes claim local forms.
    ROUTE = 0
    # LocalFormRouting::KeepLocal leaves them to filesystem resolution (the library default).
    KEEP_LOCAL = 1


_api = None
_api_lock = threading.RLock()
_dll_directories = []
_usd_library = None
_selected_sdk_root = None
_TraceCallback = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
                                  ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p)


class _TRACE_SINK_TYPE(_TraceCallback):
    # CFUNCTYPE rejects None as an argument. Convert it to a typed null pointer
    # without changing the prototype that ctypes caches for other libraries.
    _argtypes_ = _TraceCallback._argtypes_
    _restype_ = _TraceCallback._restype_
    _flags_ = _TraceCallback._flags_

    @classmethod
    def from_param(cls, value):
        return cls() if value is None else _TraceCallback.from_param(value)


# Native contexts and bindings can outlive the Python Storage. Keep each
# callable until the last native copy of its sink reports its token.
_trace_sinks = {}
_trace_ids = itertools.count(1)
_trace_cleanup_thread = None
_traces_closed = False


@_TRACE_SINK_TYPE
def _forward_trace(token, *fields):
    decoded = ((value or b"").decode("utf-8", errors="replace") for value in fields)
    _trace_sinks[token](TraceEvent(*decoded))


def _release_trace_sinks(api):
    while (token := api.ovs_python_wait_released_trace()):
        _trace_sinks.pop(token, None)


def _quiesce_traces(api):
    global _traces_closed
    with _api_lock:
        _traces_closed = True
    api.ovs_python_quiesce_traces()
    if _trace_cleanup_thread is not None:
        _trace_cleanup_thread.join()
    _trace_sinks.clear()


@contextmanager
def _storage_creation(usd_sdk_root, trace_sink):
    global _trace_cleanup_thread
    if trace_sink is not None and not callable(trace_sink):
        raise TypeError("trace_sink must be callable")
    register_plugin(usd_sdk_root=usd_sdk_root)
    api = _native()
    if trace_sink is None:
        yield api, None, None
        return

    with _api_lock:
        if _traces_closed:
            raise RuntimeError("resolver trace callbacks are shutting down")
        if _trace_cleanup_thread is None:
            worker = threading.Thread(target=_release_trace_sinks, args=(api,),
                                      name="resolver trace cleanup", daemon=True)
            worker.start()
            _trace_cleanup_thread = worker
        token = next(_trace_ids)
        _trace_sinks[token] = trace_sink
    try:
        yield api, _forward_trace, token
    except BaseException:
        # No Storage was returned. A native rejection can also have queued
        # this token for release. Tokens are unique across retries.
        _trace_sinks.pop(token, None)
        raise


def plugin_resource_directory() -> Path:
    return Path(__file__).resolve().parent / "plugin"


def cli_path() -> Path:
    name = "ovstorage-usd-resolver.exe" if os.name == "nt" else "ovstorage-usd-resolver"
    result = Path(__file__).resolve().parent / ("lib" if os.name == "nt" else "bin") / name
    if not result.is_file():
        raise RuntimeError("the resolver CLI is missing from this installation")
    return result


def _encoded_path(value) -> bytes:
    text = str(Path(value).expanduser().resolve())
    if "\0" in text:
        raise ValueError("paths cannot contain NUL")
    return text.encode("utf-8")


def _gil_release_functions():
    """This Python's GIL functions for the resolver's blocking waits (#315).

    The resolver links no Python, so it gets PyEval_SaveThread,
    PyEval_RestoreThread and a getter for the calling thread's state as
    addresses. Before Python 3.12 that getter returns the GIL holder's state,
    so PyGILState_GetThisThreadState tells the resolver whether the holder is
    the waiting thread. None when this Python exports no getter.
    """
    python = ctypes.pythonapi
    current = getattr(python, "PyThreadState_GetUnchecked", None) or getattr(
        python, "_PyThreadState_UncheckedGet", None)
    if current is None:
        return None
    owner = python.PyGILState_GetThisThreadState if sys.version_info < (3, 12) else None

    def address(function):
        return None if function is None else ctypes.cast(function, ctypes.c_void_p).value

    return (address(python.PyEval_SaveThread), address(python.PyEval_RestoreThread), address(current),
            address(owner))


def _native(usd_sdk_root=None):
    global _api, _usd_library, _selected_sdk_root
    with _api_lock:
        sdk = None if usd_sdk_root is None else Path(usd_sdk_root).expanduser().resolve()
        if _api is not None:
            if sdk is not None and sdk != _selected_sdk_root:
                raise RuntimeError("USD is already initialized with a different or unverified SDK; "
                    "restart the process and pass usd_sdk_root to Storage() or register_plugin() "
                    "before the host's first OpenUSD use")
            return _api
        if sys.platform not in ("linux", "win32"):
            raise RuntimeError("this wheel supports only Linux and Windows; use a source build on this platform")
        package = Path(__file__).resolve().parent
        if os.name == "nt":
            _dll_directories.append(os.add_dll_directory(str(package / "lib")))
        if sdk is not None:
            info = json.loads((package / "build-info.json").read_text(encoding="utf-8"))
            usd_name = "ov_25.11usd_ms.dll" if os.name == "nt" else "libov_25.11usd_ms.so"
            # The same build identity is the same build, so a signed or stripped
            # copy passes, and so are the build-time file's exact bytes, whatever
            # identity the build recorded; a library without an identity is
            # identified by its SHA-256 (cmake/BuildIdentity.cmake, ovs_same_build).
            # The file is hashed only when the identities differ.
            library = sdk / "lib" / usd_name
            supplied = _build_identity.identify(library)
            if supplied.fallback:
                warnings.warn(_build_identity.fallback_message(library), stacklevel=3)
            recorded = info["openusd"]["build_id"]
            if (supplied.identity != recorded
                    and (supplied.sha256 or _build_identity._sha256(library)) != info.get("openusd_library_sha256")):
                raise RuntimeError(f"the supplied USD library ({supplied.identity}) does not match this "
                                   f"wheel's exact Kit SDK build ({recorded})")
            if os.name == "nt":
                for directory in (sdk / "lib", sdk / "bin", sdk / "plugin" / "usd"):
                    if directory.is_dir():
                        _dll_directories.append(os.add_dll_directory(str(directory)))
            _usd_library = ctypes.CDLL(str(sdk / "lib" / usd_name), mode=ctypes.RTLD_GLOBAL)
        name = "ovstorage_usd_resolver_python.dll" if os.name == "nt" else "libovstorage_usd_resolver_python.so"
        try:
            api = ctypes.CDLL(str(package / "lib" / name))
        except OSError as exc:
            raise RuntimeError("cannot load the resolver; supply the matching Kit 25.11 SDK "
                               "and its runtime dependencies before registration") from exc
        api.ovs_python_abi_version.argtypes = []
        api.ovs_python_abi_version.restype = ctypes.c_uint
        if api.ovs_python_abi_version() != 10:
            raise RuntimeError("resolver Python/native ABI mismatch")
        api.ovs_python_quiesce_traces.argtypes = []
        api.ovs_python_quiesce_traces.restype = None
        api.ovs_python_wait_released_trace.argtypes = []
        api.ovs_python_wait_released_trace.restype = ctypes.c_void_p
        error_args = [ctypes.c_char_p, ctypes.c_size_t]
        api.ovs_python_register.argtypes = [ctypes.c_char_p] + error_args
        api.ovs_python_register.restype = ctypes.c_int
        api.ovs_python_storage_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int,
            _TRACE_SINK_TYPE, ctypes.c_void_p] + error_args
        api.ovs_python_storage_create.restype = ctypes.c_void_p
        api.ovs_python_storage_adopt.argtypes = [ctypes.c_void_p, ctypes.c_int, _TRACE_SINK_TYPE, ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int)] + error_args
        api.ovs_python_storage_adopt.restype = ctypes.c_void_p
        api.ovs_python_set_default_storage.argtypes = [ctypes.c_void_p, ctypes.c_int] + error_args
        api.ovs_python_set_default_storage.restype = ctypes.c_int
        api.ovs_python_set_default_storage_unscoped.argtypes = [ctypes.c_void_p] + error_args
        api.ovs_python_set_default_storage_unscoped.restype = ctypes.c_int
        api.ovs_python_set_local_form_routing.argtypes = [ctypes.c_int] + error_args
        api.ovs_python_set_local_form_routing.restype = ctypes.c_int
        api.ovs_python_set_default_search_path.argtypes = [ctypes.POINTER(ctypes.c_char_p), ctypes.c_size_t] + error_args
        api.ovs_python_set_default_search_path.restype = ctypes.c_int
        api.ovs_python_set_write_message.argtypes = [ctypes.c_char_p] + error_args
        api.ovs_python_set_write_message.restype = ctypes.c_int
        api.ovs_python_clear_write_message.argtypes = error_args
        api.ovs_python_clear_write_message.restype = ctypes.c_int
        api.ovs_python_storage_release_stack.argtypes = [ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int)] + error_args
        api.ovs_python_storage_release_stack.restype = ctypes.c_int
        api.ovs_python_storage_destroy.argtypes = [ctypes.c_void_p]
        api.ovs_python_storage_destroy.restype = None
        api.ovs_python_bind.argtypes = [ctypes.c_void_p] + error_args
        api.ovs_python_bind.restype = ctypes.c_void_p
        api.ovs_python_unbind.argtypes = [ctypes.c_void_p] + error_args
        api.ovs_python_unbind.restype = ctypes.c_int
        api.ovs_python_set_gil_release.argtypes = [ctypes.c_void_p] * 4 + error_args
        api.ovs_python_set_gil_release.restype = ctypes.c_int
        # A thread holding the GIL (Usd.Stage.Open, for one) releases it while
        # the resolver waits for the stack, whose worker threads may run Python.
        gil_release = _gil_release_functions()
        if gil_release is not None:
            _checked(api.ovs_python_set_gil_release, *gil_release)
        atexit.register(_quiesce_traces, api)
        _selected_sdk_root = sdk
        _api = api
        return api


def _checked(function, *arguments):
    error = ctypes.create_string_buffer(4096)
    result = function(*arguments, error, len(error))
    if not result:
        raise RuntimeError(error.value.decode("utf-8", errors="replace") or "resolver operation failed")
    return result


def _adopt_exported_handle(api, address, verify_existence, trace=None, trace_data=None):
    error = ctypes.create_string_buffer(4096)
    consumed = ctypes.c_int(0)
    handle = api.ovs_python_storage_adopt(address, int(bool(verify_existence)),
        trace, trace_data, ctypes.byref(consumed), error, len(error))
    message = error.value.decode("utf-8", errors="replace") or "resolver operation failed"
    return handle, bool(consumed.value), message


def _release_exported_handle(address, consumed):
    import ovstorage
    import ovstorage.ovstorage as native

    try:
        if not consumed:
            # Return the untouched pair to its producer before freeing the box.
            ovstorage.LayerBase.import_handle(address)
    finally:
        native._free_exported_handle(address)


def register_plugin(*, usd_sdk_root=None) -> None:
    """Register before any host resolver use; optionally select the exact Kit SDK.

    OpenUSD is supplied by the host. A different 25.11 distribution (including
    usd-core) is not ABI interchangeable with the selected Kit package.
    Repeating the same explicit SDK selection is supported. A different or
    previously unverified SDK requires a new process; registration cannot
    replace a USD runtime the host already loaded.
    """
    api = _native(usd_sdk_root)
    _checked(api.ovs_python_register, _encoded_path(plugin_resource_directory()))


def set_local_form_routing(routing: LocalFormRouting) -> None:
    """Replace the routing choice before OpenUSD constructs the chained primary resolver.

    The last choice before construction takes effect. Later calls raise RuntimeError.
    """
    selected = LocalFormRouting(routing)
    api = _native()
    _checked(api.ovs_python_set_local_form_routing, int(selected))


def set_default_search_path(directories) -> None:
    """Replace the host search path before first use or at runtime.

    Supply local directories or scheme://authority/path roots in search order.
    An empty iterable clears the host entries.
    """
    if isinstance(directories, (str, bytes, os.PathLike)):
        raise TypeError("pass an iterable of directories, even for a single path")
    encoded = []
    for directory in directories:
        entry = os.fspath(directory)
        if not isinstance(entry, str):
            raise TypeError("search path entries must be text paths")
        if "\0" in entry:
            raise ValueError("search path entries cannot contain NUL")
        encoded.append(entry.encode("utf-8"))
    entries = (ctypes.c_char_p * len(encoded))(*encoded)
    api = _native()
    _checked(api.ovs_python_set_default_search_path, entries, len(entries))


def set_default_storage(storage, scope=_SCOPE_OMITTED) -> None:
    """Install a process default, which keeps its own reference until cleared.

    The default serves every call made with no storage bound, reads and writes
    alike, and a storage bound with ``Storage.bind()`` overrides it. This lets
    code that writes layers without binding (``Sdf.Layer.Save``,
    ``Usd.Stage.Save``) work. A write uses what is bound when it runs, not the
    storage its stage was opened with: bind the stage's context around saves
    when more than one storage is in use.

    ``scope`` is deprecated and ignored: every value selects the same serving
    behavior. Explicit scope emits one native OpenUSD ``TF_WARN`` per process,
    shared with C++ and bootstrap calls. Omit the argument.
    Planned removal of the parameter in 2.0.0.

    Synchronize default changes with OpenUSD work. Closing the storage or
    releasing its stack retires it at the next default lookup. Existing
    contexts retain the closed storage.
    """
    with storage._lock:
        if storage._handle is None:
            raise RuntimeError("storage is closed")
        if scope is _SCOPE_OMITTED:
            _checked(storage._api.ovs_python_set_default_storage_unscoped, storage._handle)
        else:
            # The value is ignored; 0 is passed only to reach the deprecated
            # native entry point, which emits the process-wide warning itself.
            _checked(storage._api.ovs_python_set_default_storage, storage._handle, 0)


def clear_default_storage() -> None:
    """Clear the process default and release the reference it kept until cleared.

    Synchronize default changes with OpenUSD work; clearing does not revoke
    the storage from existing contexts. Before this package loads a storage,
    there is no default to clear, so the native library stays unloaded.
    """
    with _api_lock:
        api = _api
    if api is None:
        return
    _checked(api.ovs_python_set_default_storage_unscoped, None)


def set_write_message(message: str) -> None:
    """Set the process-wide default checkpoint message; empty means none.

    The resolver captures it when OpenUSD opens each asset for write, so set,
    await the save, then clear. Coordinate overlapping saves that need different
    messages. Local writes the resolver does not route to ovstorage ignore it.
    This loads the native library using the same host SDK rules as Storage.
    """
    if not isinstance(message, str):
        raise TypeError("message must be a str")
    if "\0" in message:
        raise ValueError("message cannot contain NUL")
    api = _native()
    _checked(api.ovs_python_set_write_message, message.encode("utf-8"))


def clear_write_message() -> None:
    """Clear the process-wide default checkpoint message without loading native code.

    Each asset keeps the message captured when OpenUSD opened it for write;
    clearing after awaiting the save is safe. Local writes the resolver does
    not route to ovstorage ignore the message. Before the native library loads,
    this is a no-op.
    """
    with _api_lock:
        api = _api
    if api is None:
        return
    _checked(api.ovs_python_clear_write_message)


class Storage:
    """Own a configured resolver storage; provider directories are explicitly trusted.

    For providers from the ovstorage wheel, pass
    plugin_directory=ovstorage.bundled_plugins_dir(). Omit it for built-in file IO.
    Pass usd_sdk_root to verify/select the matching SDK before registration.
    Without it, the embedding host is responsible for its already-loaded USD ABI.
    Construction reports invalid configuration immediately. Binding is scoped
    to the current OS thread and must be unwound in reverse nesting order.

    trace_sink(event) receives every resolver and storage trace event for this
    storage. TraceEvent fields are redacted. A failed open emits open_asset.end
    with a code such as not_found. Calls may arrive concurrently from any thread,
    including host-created threads. ctypes acquires the GIL for each callback.
    A thread holding the GIL releases it while the resolver waits for the
    stack, so the stack's worker threads can run Python. A host waiting for
    resolver workers in its own native code must release the GIL itself.
    Keep the callback quick and do not call close(), release_stack(), or OpenUSD
    from it. Native contexts and bindings retain the callable past close(). The
    callable is released after the last native storage owner or at interpreter exit.
    """
    def __init__(self, config_path, *, plugin_directory=None, verify_existence=False, usd_sdk_root=None,
                 trace_sink=None):
        with _storage_creation(usd_sdk_root, trace_sink) as (api, trace, token):
            handle = _checked(api.ovs_python_storage_create,
                _encoded_path(config_path),
                None if plugin_directory is None else _encoded_path(plugin_directory),
                int(bool(verify_existence)), trace, token)
            try:
                self._attach(api, handle)
            except BaseException:
                api.ovs_python_storage_destroy(handle)
                raise

    def _attach(self, api, handle):
        lock = self._lock = threading.RLock()
        self._api = api
        self._handle = handle
        owner_ref = weakref.ref(self)

        def destroy():
            # Interpreter exit may finalize a live owner while another thread is closing it.
            with lock:
                owner = owner_ref()
                if owner is not None:
                    owner._handle = None
                api.ovs_python_storage_destroy(handle)

        self._finalizer = weakref.finalize(self, destroy)
        return self

    @classmethod
    def from_stack(cls, stack, *, verify_existence=False, usd_sdk_root=None, trace_sink=None):
        """Adopt an ovstorage built stack through its integer export_handle().

        No stack is rebuilt and no provider plugins are loaded. The export box
        is released on success or failure; the caller's stack remains usable.
        Keep the interpreter, exported stack, and any OwnedLoop driving Python
        layers alive until the resolver releases the stack and all materialization
        leases. close() releases the stack even when bindings or contexts survive.
        Use release_stack() before close() to query the remaining lease count.
        Capsule exports are unsupported.

        trace_sink receives every redacted TraceEvent under the same threading
        and lifetime rules as Storage(): it may run concurrently on host threads,
        stays alive with the native storage, and is silenced at interpreter exit.
        Keep it quick and do not call close(), release_stack(), or OpenUSD from it.
        """
        with _storage_creation(usd_sdk_root, trace_sink) as (api, trace, token):
            address = stack.export_handle()
            if not isinstance(address, int):
                raise TypeError("stack.export_handle() must return an integer address; capsules are unsupported")
            if address == 0:
                raise RuntimeError("stack.export_handle() returned a null address")
            handle = None
            consumed = False
            try:
                try:
                    handle, consumed, message = _adopt_exported_handle(api, address, verify_existence, trace, token)
                finally:
                    _release_exported_handle(address, consumed)
                if not handle:
                    raise RuntimeError(message)
                return cls.__new__(cls)._attach(api, handle)
            except BaseException:
                if handle:
                    api.ovs_python_storage_destroy(handle)
                raise

    def close(self) -> None:
        """Cancel pending stack operations, drain in-flight calls and release this owner.

        Existing bindings and captured contexts retain a closed storage. Use
        release_stack() before close() if you need the live lease count.
        """
        with self._lock:
            if self._handle is not None:
                _checked(self._api.ovs_python_storage_release_stack, self._handle, None)
            self._handle = None
            self._finalizer()

    def release_stack(self) -> int:
        """Drop the native storage's reference to the stack without releasing this owner.

        Cancels pending stack operations, then waits for in-flight bridge calls
        to finish. Returns the number of live materialization leases. Surviving
        bindings and captured contexts fail closed on later opens. The next
        default lookup retires the closed storage. Call close() to release this
        owner when you no longer need to query the count.
        """
        with self._lock:
            if self._handle is None:
                raise RuntimeError("storage is closed")
            leases = ctypes.c_int(0)
            _checked(self._api.ovs_python_storage_release_stack, self._handle, ctypes.byref(leases))
            return leases.value

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def bind(self):
        """Bind on this thread. Do not suspend an async task within this scope."""
        return _BindingScope(self)


class _BindingScope:
    def __init__(self, storage):
        self._storage = storage
        self._binding = None

    def __enter__(self):
        with self._storage._lock:
            if self._binding is not None:
                raise RuntimeError("context scope is already entered")
            if self._storage._handle is None:
                raise RuntimeError("storage is closed")
            self._binding = _checked(self._storage._api.ovs_python_bind, self._storage._handle)
        return self._storage

    def __exit__(self, *_):
        if self._binding is None:
            raise RuntimeError("context scope is not entered")
        _checked(self._storage._api.ovs_python_unbind, self._binding)
        self._binding = None
