# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
import builtins
import os
from typing import Any, AsyncIterator, Awaitable, Callable, Literal, Mapping, Sequence, overload, type_check_only

import ovstorage.address as address
import ovstorage.alias as alias
import ovstorage.byte_cache as byte_cache
import ovstorage.copy_rename_fallback as copy_rename_fallback
import ovstorage.file as file
import ovstorage.hub_cache as hub_cache
import ovstorage.metadata_cache as metadata_cache
import ovstorage.plugin as plugin
import ovstorage.redirect_follower as redirect_follower
import ovstorage.retry as retry
import ovstorage.router as router

__version__: str
ANONYMOUS_PRINCIPAL_ID: str
EXT_AUTH_CREDENTIAL: str
EXT_PRINCIPAL_DISPLAY_NAME: str
EXT_PRINCIPAL_ID: str
INFO_FIELDS_ALL: int
INFO_FIELD_CHECKSUMS: int
INFO_FIELD_CONTENT_TYPE: int
INFO_FIELD_ETAG: int
INFO_FIELD_MODIFIED_BY: int
INFO_FIELD_MTIME: int
INFO_FIELD_PERMISSIONS: int
INFO_FIELD_SIZE: int
INFO_FIELD_SYSTEM_METADATA: int
INFO_FIELD_USER_METADATA: int
INFO_FIELD_VERSION: int
__all__ = [
    "ANONYMOUS_PRINCIPAL_ID",
    "AccessDecision",
    "AddressRoot",
    "AddressVisibilityOverride",
    "Alias",
    "AliasChainTooLongError",
    "AliasRequest",
    "AlreadyExistsError",
    "AsyncAddressRootSnapshotStream",
    "AsyncAuthEventStream",
    "AsyncBodyInput",
    "AsyncChangeEventStream",
    "AsyncConnectionSnapshotStream",
    "AsyncInfoStream",
    "AsyncReadStream",
    "AuthCancelledError",
    "AuthCredential",
    "AuthEvent",
    "AuthExpiredError",
    "AuthRequiredError",
    "AuthorizationLeaseExpiredError",
    "BackendKindDescriptor",
    "BrokerRequiredError",
    "BrokerUnavailableError",
    "CacheCorruptError",
    "CacheLockContentionError",
    "CancelledBucketError",
    "CancelledError",
    "Capabilities",
    "ChangeEvent",
    "CommitAmbiguousError",
    "PartialCompletionError",
    "ConfigValue",
    "ConflictError",
    "Connection",
    "ConnectionRequest",
    "ContentChecksumMismatchError",
    "ContentMismatchError",
    "CredentialCacheDurability",
    "CredentialExpiredError",
    "CredentialUnavailableError",
    "DeadlineExceededError",
    "DirectoryNotEmptyError",
    "EXT_AUTH_CREDENTIAL",
    "EXT_PRINCIPAL_DISPLAY_NAME",
    "EXT_PRINCIPAL_ID",
    "Error",
    "INFO_FIELDS_ALL",
    "INFO_FIELD_CHECKSUMS",
    "INFO_FIELD_CONTENT_TYPE",
    "INFO_FIELD_ETAG",
    "INFO_FIELD_MODIFIED_BY",
    "INFO_FIELD_MTIME",
    "INFO_FIELD_PERMISSIONS",
    "INFO_FIELD_SIZE",
    "INFO_FIELD_SYSTEM_METADATA",
    "INFO_FIELD_USER_METADATA",
    "INFO_FIELD_VERSION",
    "IncompatibleTypeError",
    "Info",
    "IntegrityFailureError",
    "InteractiveAuthCapability",
    "InternalBucketError",
    "InternalError",
    "InvalidArgumentError",
    "InvalidBucketError",
    "LayerBase",
    "Listing",
    "LocalDelegate",
    "LockedError",
    "NamedPipeTransport",
    "NetworkFilesystemRefusedError",
    "NoRouteError",
    "NotConfiguredError",
    "NotFoundBucketError",
    "NotFoundError",
    "ObjectModifiedError",
    "PermissionBucketError",
    "PermissionDeniedError",
    "PluginRegistry",
    "PluginRejectedError",
    "PolicyEpochStaleError",
    "PreconditionBucketError",
    "PreconditionFailedError",
    "ReadCapExceededError",
    "RedirectExpiredError",
    "ResourceExhaustedBucketError",
    "ResourceExhaustedError",
    "RouteConflictError",
    "SecretBundle",
    "SecretValue",
    "ServiceEntry",
    "Stack",
    "StagingExpiredError",
    "StateRootUnavailableError",
    "TcpTransport",
    "TransientBucketError",
    "TransientError",
    "UdsTransport",
    "UnsupportedBucketError",
    "UnsupportedError",
    "__version__",
    "address",
    "alias",
    "byte_cache",
    "copy_rename_fallback",
    "file",
    "free_exported_handle",
    "hub_cache",
    "init_auth_substrate",
    "is_runtime_thread",
    "metadata_cache",
    "plugin",
    "plugin_abi_version",
    "redirect_follower",
    "retry",
    "router",
]


def free_exported_handle(address: int) -> None: ...


def init_auth_substrate(auth_dir: str | None = None) -> None: ...


def is_runtime_thread() -> bool: ...


def plugin_abi_version() -> int: ...


class CredentialCacheDurability:
    PERSISTENT: int
    IN_MEMORY_ONLY: int


class InteractiveAuthCapability:
    BROWSER: int
    HEADLESS: int
    NONE: int


class TcpTransport:
    peer_addr: str
    tls_client_cert: bytes | None


class UdsTransport:
    uid: int
    gid: int
    pid: int


class NamedPipeTransport:
    sid: str
    pid: int


class AuthCredential:
    bearer: bytes | None
    transport: TcpTransport | UdsTransport | NamedPipeTransport
    forwarded: list[tuple[str, str]] | None

    @staticmethod
    def decode(bytes: bytes) -> AuthCredential: ...


class Error(Exception):
    code: str
    next_action: str | None


# One base per coarse error bucket; per-code exceptions below subclass the base
# for their `ErrorCode.bucket()`, so callers can `isinstance`-match a whole
# taxonomy bucket without enumerating each code.
class NotFoundBucketError(Error): ...
class PermissionBucketError(Error): ...
class PreconditionBucketError(Error): ...
class InvalidBucketError(Error): ...
class TransientBucketError(Error): ...
class ResourceExhaustedBucketError(Error): ...
class UnsupportedBucketError(Error): ...
class CancelledBucketError(Error): ...
class InternalBucketError(Error): ...


class NotFoundError(NotFoundBucketError): ...
class AlreadyExistsError(PreconditionBucketError): ...
class PermissionDeniedError(PermissionBucketError): ...
class PreconditionFailedError(PreconditionBucketError): ...
class ConflictError(PreconditionBucketError): ...
class DirectoryNotEmptyError(PreconditionBucketError): ...
class UnsupportedError(UnsupportedBucketError): ...
class InvalidArgumentError(InvalidBucketError): ...
class IncompatibleTypeError(PreconditionBucketError): ...
class LockedError(PreconditionBucketError): ...
class CancelledError(CancelledBucketError): ...
class DeadlineExceededError(TransientBucketError): ...
class TransientError(TransientBucketError): ...
class ResourceExhaustedError(ResourceExhaustedBucketError): ...
class IntegrityFailureError(InternalBucketError): ...
class InternalError(InternalBucketError): ...
class BrokerUnavailableError(TransientBucketError): ...
class BrokerRequiredError(PreconditionBucketError): ...
class RedirectExpiredError(PreconditionBucketError): ...
class PolicyEpochStaleError(PreconditionBucketError): ...
class AuthorizationLeaseExpiredError(TransientBucketError): ...
class CacheCorruptError(InternalBucketError): ...
class StagingExpiredError(PreconditionBucketError): ...
class CommitAmbiguousError(InternalBucketError): ...
class PartialCompletionError(InternalBucketError): ...
class CacheLockContentionError(TransientBucketError): ...
class StateRootUnavailableError(PreconditionBucketError): ...
class NetworkFilesystemRefusedError(InternalBucketError): ...
class ObjectModifiedError(PreconditionBucketError): ...
class NoRouteError(NotFoundBucketError): ...
class RouteConflictError(PreconditionBucketError): ...
class NotConfiguredError(NotFoundBucketError): ...
class AliasChainTooLongError(InvalidBucketError): ...
class ReadCapExceededError(InvalidBucketError): ...
class CredentialExpiredError(PermissionBucketError): ...
class CredentialUnavailableError(PermissionBucketError): ...
class AuthRequiredError(PermissionBucketError): ...
class AuthCancelledError(PermissionBucketError): ...
class AuthExpiredError(PermissionBucketError): ...
class ContentMismatchError(PreconditionBucketError): ...
class ContentChecksumMismatchError(PreconditionBucketError): ...
class PluginRejectedError(PermissionBucketError): ...


class Info:
    address: str
    kind: str
    size: int | None
    mtime_unix_nanos: int | None
    etag: str | None
    etag_strength: str | None
    versioned_address: str | None
    version: str | None
    system_metadata: dict[str, str]
    user_metadata: dict[str, str]


class Listing:
    """A collected listing: the entries buffered so far and whether the
    stream still had more when ``max_results`` was reached. A truncated
    listing is not the whole directory."""

    items: list[Info]
    truncated: bool


class AsyncInfoStream(AsyncIterator[Info]):
    """Async iterator over `Info` entries from `LayerBase.list_stream()`."""

    def __aiter__(self) -> AsyncInfoStream: ...
    async def __anext__(self) -> Info: ...
    async def aclose(self) -> None: ...


class LocalDelegate:
    """Lease-backed local path returned by `LayerBase.materialize()`."""

    path: str
    info: Info

    @property
    def closed(self) -> bool: ...
    def __fspath__(self) -> str: ...
    async def __aenter__(self) -> LocalDelegate: ...
    async def __aexit__(
        self,
        _exc_type: type | None = None,
        _exc: BaseException | None = None,
        _tb: object | None = None,
    ) -> bool: ...
    def __enter__(self) -> LocalDelegate: ...
    def __exit__(
        self,
        _exc_type: type | None = None,
        _exc: BaseException | None = None,
        _tb: object | None = None,
    ) -> bool: ...
    def close(self) -> None: ...


class AccessDecision:
    allowed: bool
    denied_read: bool
    denied_write: bool
    denied_delete: bool
    denied_update_metadata: bool
    reason: str | None


class AsyncReadStream(AsyncIterator[bytes]):
    """Owned byte stream consumed with ``async for``.

    Await ``aclose()`` to stop early; garbage collection also tears down the
    stream. Closing or dropping the handle ends iteration cleanly with
    ``StopAsyncIteration``; bytes collected before an early stop are a partial
    body. Errors are terminal: after an error, further pulls end iteration.
    A ``max_bytes`` overflow can raise ReadCapExceededError mid-stream after
    earlier chunks have been delivered.
    """

    def __aiter__(self) -> AsyncReadStream: ...
    async def __anext__(self) -> bytes: ...
    async def aclose(self) -> None: ...


class AsyncBodyInput(AsyncIterator[bytes]):
    def __aiter__(self) -> AsyncBodyInput: ...
    async def __anext__(self) -> bytes: ...
    async def aclose(self) -> None: ...


class ConfigValue:
    @classmethod
    def string(cls, value: str) -> ConfigValue: ...
    @classmethod
    def int_(cls, value: int) -> ConfigValue: ...
    @classmethod
    def bool_(cls, value: bool) -> ConfigValue: ...
    @classmethod
    def toml(cls, toml: str) -> ConfigValue: ...
    @property
    def kind(self) -> str: ...
    @property
    def as_string(self) -> str | None: ...
    @property
    def as_int(self) -> int | None: ...
    @property
    def as_bool(self) -> bool | None: ...
    @property
    def as_toml(self) -> str | None: ...


class SecretValue:
    @classmethod
    def bytes(cls, data: builtins.bytes) -> SecretValue: ...
    @classmethod
    def file(cls, data: builtins.bytes) -> SecretValue: ...
    @classmethod
    def oauth_token(
        cls,
        token: builtins.bytes,
        refresh: builtins.bytes | None = None,
        expires_at_unix_nanos: int | None = None,
    ) -> SecretValue: ...
    @classmethod
    def mtls_cert_pair(cls, cert_pem: builtins.bytes, key_pem: builtins.bytes) -> SecretValue: ...
    @classmethod
    def system_identity(cls) -> SecretValue: ...


class SecretBundle:
    """Constructible compatibility value; no Python operation accepts it."""

    def __init__(self) -> None: ...
    def add(self, key: str, value: SecretValue) -> None: ...


class ConnectionRequest:
    def __new__(cls, backend_kind: str) -> ConnectionRequest: ...
    def add_config(self, key: str, value: ConfigValue) -> None: ...
    def add_credential(self, key: str, value: SecretValue) -> None: ...
    def set_persist(self, persist: bool) -> None: ...
    def set_display_name(self, display_name: str | None = None) -> None: ...


class Capabilities:
    @property
    def supports_write(self) -> bool: ...
    @property
    def supports_list(self) -> bool: ...
    @property
    def supports_if_match_write(self) -> bool: ...
    @property
    def supports_if_match_delete(self) -> bool: ...
    @property
    def supports_no_overwrite_write(self) -> bool: ...
    @property
    def supports_recursive_list(self) -> bool: ...
    @property
    def has_real_directories(self) -> bool: ...
    @property
    def writes_are_atomic(self) -> bool: ...
    @property
    def supports_copy(self) -> bool: ...
    @property
    def supports_rename(self) -> bool: ...
    @property
    def supports_access_check(self) -> bool: ...
    @property
    def supports_watch_directory(self) -> bool: ...
    @property
    def supports_version_listing(self) -> bool: ...
    @property
    def redirect_size_threshold(self) -> int | None: ...
    @property
    def supports_native_metadata_patch(self) -> bool: ...
    @property
    def supports_metadata_rewrite_emulation(self) -> bool: ...
    @property
    def supports_server_side_copy(self) -> bool: ...
    @property
    def supports_server_side_rename(self) -> bool: ...
    @property
    def supports_atomic_rename(self) -> bool: ...
    @property
    def supports_write_stream(self) -> bool: ...
    @property
    def supports_write_redirect(self) -> bool: ...
    @property
    def supports_delete(self) -> bool: ...
    @property
    def wants_list_backed_stat(self) -> bool: ...
    @property
    def populates_subdirectory_metadata(self) -> bool: ...
    @property
    def supports_create_directory(self) -> bool: ...
    @property
    def supports_delete_directory(self) -> bool: ...
    @property
    def populates_effective_permissions_on_stat(self) -> bool: ...
    @property
    def list_entry_fields(self) -> int:
        """The fields every file entry of a one-level listing carries, as a mask of the `INFO_FIELD_*` constants."""
        ...
    @property
    def stat_fields(self) -> int:
        """The fields a `stat` that asks for none carries, as a mask of the `INFO_FIELD_*` constants."""
        ...
    @property
    def version_list_order(self) -> str | None:
        """The order `list_versions` returns versions in, or None when the root states none."""
        ...
    @property
    def watch_directory_max_lag_nanos(self) -> int | None:
        """The longest a directory watch may lag behind a change, or None for no stated bound."""
        ...
    @property
    def watch_directory_kinds(self) -> list[str]:
        """The change kinds a directory watch reports, as `ChangeEvent.kind` spells them."""
        ...


class Connection:
    @property
    def id(self) -> str: ...
    @property
    def backend_kind(self) -> str: ...
    @property
    def display_name(self) -> str: ...
    @property
    def access_mode(self) -> str | None:
        """Stored access mode, or None when the backend stores none."""
        ...
    @property
    def visible(self) -> bool | None:
        """Stored visibility, or None when the backend stores none."""
        ...
    @property
    def owning_target(self) -> str | None: ...
    @property
    def addresses(self) -> list[str]: ...
    @property
    def auth_state_kind(self) -> str: ...
    @property
    def capabilities(self) -> Capabilities: ...
    @property
    def user_metadata(self) -> dict[str, str]: ...


class AuthEvent:
    @property
    def kind(self) -> str: ...
    @property
    def url(self) -> str | None: ...
    @property
    def user_code(self) -> str | None: ...
    @property
    def verification_url(self) -> str | None: ...
    @property
    def expires_at_unix_nanos(self) -> int | None: ...
    @property
    def interval_seconds(self) -> float | None: ...
    @property
    def message(self) -> str | None: ...
    @property
    def connection(self) -> Connection | None: ...
    @property
    def oauth_access_token(self) -> bytes | None: ...
    @property
    def oauth_refresh_token(self) -> bytes | None: ...
    @property
    def error_code(self) -> str | None: ...


class AsyncAuthEventStream(AsyncIterator[AuthEvent]):
    def __aiter__(self) -> AsyncAuthEventStream: ...
    async def __anext__(self) -> AuthEvent: ...
    async def aclose(self) -> None: ...


class AliasRequest:
    """Constructible compatibility value; no Python operation accepts it."""

    def __new__(cls, from_: str, to: str) -> AliasRequest: ...
    def set_visibility(self, visibility: str) -> None: ...
    def set_persist(self, persist: bool) -> None: ...
    def set_display_name(self, display_name: str | None = None) -> None: ...
    def add_user_metadata(self, key: str, value: str) -> None: ...


class Alias:
    @property
    def id(self) -> str: ...
    @property
    def from_(self) -> str: ...
    @property
    def to(self) -> str: ...
    @property
    def visibility(self) -> str: ...
    @property
    def state_kind(self) -> str: ...
    @property
    def display_name(self) -> str | None: ...
    @property
    def user_metadata(self) -> dict[str, str]: ...


class AsyncAddressRootSnapshotStream(AsyncIterator[list[AddressRoot]]):
    def __aiter__(self) -> AsyncAddressRootSnapshotStream: ...
    async def __anext__(self) -> list[AddressRoot]: ...
    async def aclose(self) -> None: ...


class AsyncConnectionSnapshotStream(AsyncIterator[list[Connection]]):
    def __aiter__(self) -> AsyncConnectionSnapshotStream: ...
    async def __anext__(self) -> list[Connection]: ...
    async def aclose(self) -> None: ...


class AddressVisibilityOverride:
    @property
    def address(self) -> str: ...
    @property
    def visibility(self) -> str: ...
    @property
    def persisted(self) -> bool: ...


class AddressRoot:
    """One address root, with every field of the native root info."""

    @property
    def address(self) -> str: ...
    @property
    def backend_kind(self) -> str: ...
    @property
    def display_name(self) -> str | None: ...
    @property
    def connection_id(self) -> str | None: ...
    @property
    def owning_target(self) -> str | None:
        """The layer instance that owns connection_id; None when no connection owns the root."""
    @property
    def case_insensitive(self) -> bool:
        """Whether addresses match this root with ASCII case folding."""
    @property
    def reads_in_place(self) -> bool:
        """Whether a whole-object read hands back the stored file itself."""
    @property
    def range_read_strategy(
        self,
    ) -> Literal["Native", "CachedReadThrough", "MaterializeOnly", "Unsupported"]: ...
    @property
    def source_kind(
        self,
    ) -> Literal["Static", "ConnectionContributed", "BrokerDelivered", "Alias"]:
        """Where the route comes from; the source_* properties carry what each kind adds."""
    @property
    def source_static_layer(
        self,
    ) -> Literal["Programmatic", "Env", "Project", "User", "Machine"] | None: ...
    @property
    def source_connection_id(self) -> str | None: ...
    @property
    def source_broker_principal(self) -> str | None: ...
    @property
    def source_alias_to(self) -> str | None: ...
    @property
    def source_alias_source_kind(
        self,
    ) -> Literal["Static", "Runtime", "BrokerDelivered"] | None: ...
    @property
    def source_alias_source_static_layer(
        self,
    ) -> Literal["Programmatic", "Env", "Project", "User", "Machine"] | None: ...
    @property
    def source_alias_source_runtime_persisted(self) -> bool | None: ...
    @property
    def source_alias_source_broker_principal(self) -> str | None: ...
    @property
    def alias_state_kind(self) -> Literal["Live", "Dangling", "ChainTooLong"] | None:
        """The alias state of an alias root; None for any other root."""
    @property
    def alias_state_chain_too_long_reason(self) -> str | None: ...
    @property
    def visible(self) -> bool: ...
    @property
    def icon(self) -> bytes | None: ...
    @property
    def visibility(self) -> str: ...
    @property
    def capabilities(self) -> Capabilities: ...
    @property
    def user_metadata(self) -> dict[str, str]: ...
    @property
    def services(self) -> list[ServiceEntry]:
        """The services associated with this root; filter by transport and kind."""
    @property
    def services_refreshed_at_unix_nanos(self) -> int:
        """When the provider last obtained services; 0 when it never did."""


class ServiceEntry:
    """One service associated with an address root."""

    @property
    def kind(self) -> str:
        """Transport-defined identifier; for grpc, the fully-qualified service name."""
    @property
    def endpoint(self) -> str: ...
    @property
    def transport(self) -> str: ...
    @property
    def tls(self) -> Literal["Default", "Required", "Plaintext"]: ...
    @property
    def auth_realm(self) -> str | None:
        """The sign-in the service accepts: a realm name, or "none"."""
    @property
    def auth_owning_target(self) -> str | None: ...
    @property
    def auth_connection_id(self) -> str | None: ...
    @property
    def source(self) -> Literal["Discovered", "Declared"]: ...
    @property
    def provider(self) -> str | None: ...
    @property
    def metadata(self) -> dict[str, str]: ...


class BackendKindDescriptor:
    @property
    def kind(self) -> str: ...
    @property
    def display_name(self) -> str: ...
    @property
    def description(self) -> str | None: ...
    @property
    def supports_runtime_add(self) -> bool: ...


class ChangeEvent:
    @property
    def event_type(self) -> str: ...
    @property
    def address(self) -> str | None: ...
    @property
    def kind(self) -> str | None: ...
    @property
    def etag(self) -> str | None: ...
    @property
    def version(self) -> str | None: ...
    @property
    def size(self) -> int | None: ...
    @property
    def mtime_unix_nanos(self) -> int | None: ...
    @property
    def at_unix_nanos(self) -> int | None: ...
    @property
    def since_unix_nanos(self) -> int | None: ...


class AsyncChangeEventStream(AsyncIterator[ChangeEvent]):
    def __aiter__(self) -> AsyncChangeEventStream: ...
    async def __anext__(self) -> ChangeEvent: ...
    async def aclose(self) -> None: ...


class PluginRegistry:
    """Plugin libraries a `Stack` composition may draw Layer factories from.

    Each entry is either the path of a plugin library file, or the path of a
    directory holding them (the `plugins/` directory of a release archive, for
    example). A directory is scanned one level deep — subdirectories are not
    descended — for files named `libovstorage_plugin_*.so` /
    `libovstorage_plugin_*.dylib` on Unix and `ovstorage_plugin_*.dll` on
    Windows, in sorted order, so the same directory always registers the same
    kinds in the same order. Files that do not match that shape are ignored.

    A matching file that cannot be loaded is skipped only for the reasons a
    release directory legitimately contains one: it has no plugin manifest, it
    is a `test_only` plugin refused by policy, or it was built for an
    incompatible ABI. Anything else — a truncated or corrupt cdylib, a foreign
    architecture, a plugin whose init fails — raises rather than being stepped
    over, because those indicate a broken installation rather than a file that
    simply is not for this host.

    A directory that yields no usable plugin raises `InvalidArgumentError`, as
    does a path that is neither an existing directory nor a loadable plugin
    library.

    Nothing is opened until `Stack.build()`, so load failures surface there.
    """

    # `str` and any `os.PathLike[str]` -- notably `pathlib.Path`, which is
    # what `bundled_plugins_dir()` returns. `bytes` paths are rejected at
    # runtime, so they are deliberately not in the annotation.
    def __new__(
        cls, paths: Sequence[str | os.PathLike[str]] = ...
    ) -> PluginRegistry: ...
    def add(self, path: str | os.PathLike[str]) -> PluginRegistry: ...


class LayerBase:
    @overload
    def __new__(
        cls,
        inner: LayerBase,
    ) -> LayerBase: ...
    @overload
    def __new__(
        cls,
        *,
        name: str,
        layer_type: Literal["backend"],
        roots: list[str] | None = ...,
    ) -> LayerBase: ...
    @overload
    def __new__(
        cls,
        *,
        name: str,
        layer_type: Literal["wrapper"],
        inner: str,
    ) -> LayerBase: ...
    @property
    def layer_type(self) -> str: ...
    def export_handle(self, capsule: bool = False) -> Any: ...
    @staticmethod
    def import_handle(handle: Any) -> LayerBase: ...
    @property
    def cred_epoch(self) -> int: ...
    @property
    def interactive_auth_capability(self) -> int: ...
    async def set_credential(
        self,
        backend_id: str,
        principal_id: str,
        credential: Mapping[str, Any],
    ) -> None: ...
    async def refresh_credentials(
        self,
        backend_id: str,
        principal_id: str | None = None,
    ) -> None: ...
    async def update_connection_credentials(
        self,
        target: str,
        connection_id: str,
        credentials: dict[str, SecretValue],
    ) -> None: ...
    async def add_connection(
        self,
        target: str,
        request: ConnectionRequest,
    ) -> Connection:
        """Add through the layer handle; built stacks and imported handles work.

        target is the layer's instance name in the stack, as reported by
        Connection.owning_target; it is not the plugin kind that
        set_credential/refresh_credentials take.
        Raises NotFoundError for an unknown target, UnsupportedError when the
        backend does not support adding, and RouteConflictError when another
        backend already serves the root.
        On an unbuilt declaration-form instance, the call itself raises
        NotConfiguredError before any coroutine is returned.
        The request is consumed only on the coroutine's first step; cancellation
        before that step leaves it unsubmitted and reusable. Reusing or
        modifying a consumed request raises ovstorage.Error ("ConnectionRequest
        already consumed").
        Runtime-added connections are outside set_credential/refresh_credentials
        fan-out, and the credential callback is never consulted for them; use
        update_connection_credentials for their credentials.
        CommitAmbiguousError means the mutation was reported as applied, but
        the backend or a layer above it could not confirm its derived state;
        treat the outcome as uncertain. It is not retryable:
        a retry may report AlreadyExistsError or register a duplicate connection,
        depending on the backend. Re-read list_connections.

        Cancellation after dispatch may follow a committed mutation. On
        asyncio.CancelledError, re-read the backend's current connection state
        before retrying.
        """
        ...
    async def replace_connection(
        self,
        target: str,
        connection_id: str,
        request: ConnectionRequest,
    ) -> Connection:
        """Replace without a remove/add gap on built stacks and imported handles.

        target is the layer's instance name in the stack, as reported by
        Connection.owning_target; it is not the plugin kind that
        set_credential/refresh_credentials take.
        Raises NotFoundError for an unknown target or incumbent connection ID,
        UnsupportedError when the backend does not support replacement, and
        RouteConflictError for a root conflict rejected before commit, leaving
        the incumbent unchanged. If the router discovers a sibling root conflict
        after the backend commits, it attempts to remove the successor and
        raises CommitAmbiguousError. The incumbent is already retired, even
        when removing the successor succeeds.
        On an unbuilt declaration-form instance, the call itself raises
        NotConfiguredError before any coroutine is returned.
        The request is consumed only on the coroutine's first step; closing it
        or cancelling its task before that step leaves it unsubmitted and
        reusable. Reusing or modifying a consumed request raises ovstorage.Error
        ("ConnectionRequest already consumed").
        The successor has a fresh ID and is outside
        set_credential/refresh_credentials fan-out; the credential callback is
        never consulted for it. Use update_connection_credentials for its
        credentials.
        CommitAmbiguousError means the mutation was reported as applied, but
        the backend or a layer above it could not confirm its derived state;
        treat the outcome as uncertain. It is not retryable:
        a retry may report NotFoundError. Re-read list_connections and
        list_address_roots before taking further action.

        Cancellation after dispatch may follow a committed mutation. On
        asyncio.CancelledError, re-read the backend's current connection state
        before retrying.
        """
        ...
    async def remove_connection(
        self,
        target: str,
        connection_id: str,
    ) -> None:
        """Remove through the layer handle, including imported handles.

        target is the layer's instance name in the stack, as reported by
        Connection.owning_target; it is not the plugin kind that
        set_credential/refresh_credentials take.
        Raises NotFoundError for an unknown target or connection ID and
        UnsupportedError when the backend does not support removal.
        On an unbuilt declaration-form instance, the call itself raises
        NotConfiguredError before any coroutine is returned.
        Afterward, operations on addresses that no remaining connection serves
        raise NoRouteError. Removal does not guarantee that the durable
        credential was deleted: deletion may be skipped when another live
        connection shares its stable id, or a durable delete failure is
        recorded without failing removal. When deletion runs and succeeds, the
        stored credential is gone from this machine. This does not revoke tokens
        already issued: they remain valid at the identity provider until
        they expire, and other processes on this machine may keep serving until
        their access tokens expire or the server rejects them. Use the
        provider's revocation or account tools to invalidate credentials there.
        Removing a build-declared connection leaves its credential tracking
        record until the next set_credential or refresh_credentials call for
        its kind, which reports NotFoundError for that connection and drops the
        record. Re-adding via add_connection does not restore
        set_credential/refresh_credentials fan-out; use
        update_connection_credentials for its credentials.

        CommitAmbiguousError means the mutation was reported as applied, but
        the backend or a layer above it could not confirm its derived state;
        treat the outcome as uncertain. It is not retryable:
        a retry may report NotFoundError. Re-read list_connections.

        Cancellation after dispatch may follow a committed mutation. On
        asyncio.CancelledError, re-read the backend's current connection state
        before retrying.
        """
        ...
    async def update_connection_attributes(
        self,
        target: str,
        connection_id: str,
        *,
        display_name: str | None = None,
        access_mode: str | None = None,
        visible: bool | None = None,
        user_metadata: dict[str, str | None] | None = None,
    ) -> Connection:
        """Patch through the layer handle, including imported handles.

        target is the layer's instance name in the stack, as reported by
        Connection.owning_target; it is not the plugin kind that
        set_credential/refresh_credentials take.
        Raises NotFoundError for an unknown target or connection ID and
        UnsupportedError when the backend does not support attribute updates.
        On an unbuilt declaration-form instance, the call itself raises
        NotConfiguredError before any coroutine is returned.
        Omitted or None display_name, access_mode, and visible are unchanged.
        A None metadata value removes that key; omitted metadata keys are unchanged.
        access_mode and visible are forwarded to the backend. The s3, gcs,
        azure, huggingface, broker-client, services-client, http, nucleus, and
        opendal backends raise UnsupportedError before applying any part of a
        patch containing either field. For its own connections, the alias layer
        ignores access_mode and rejects visible with InvalidArgumentError.
        CommitAmbiguousError means the mutation was reported as applied, but
        the backend or a layer above it could not confirm its derived state;
        treat the outcome as uncertain. It is not retryable:
        re-read list_connections to inspect display_name, access_mode, visible,
        and user_metadata.

        Cancellation after dispatch may follow a committed mutation. On
        asyncio.CancelledError, re-read list_connections before retrying.
        """
        ...
    async def authenticate_connection(
        self,
        target: str,
        connection_id: str,
        capability: int | None = None,
        auto_open_browser: bool = False,
    ) -> AsyncAuthEventStream: ...
    async def list_connections(self) -> list[Connection]: ...
    async def list_address_roots(self) -> list[AddressRoot]: ...
    async def root_info_for(self, address: str) -> AddressRoot:
        """The address root that serves address, with every root-info field."""
    async def watch_connections(self) -> AsyncConnectionSnapshotStream: ...
    async def watch_address_roots(self) -> AsyncAddressRootSnapshotStream: ...
    async def stat(
        self,
        address: str,
        fields: int = 0,
        versioned_address: bool = False,
    ) -> Info: ...
    async def read_bytes(
        self,
        address: str,
        max_bytes: int | None = None,
    ) -> tuple[bytes, Info]: ...
    async def read(
        self,
        address: str,
        if_match: str | None = None,
        range_start: int | None = None,
        range_end_inclusive: int | None = None,
        max_bytes: int | None = None,
    ) -> tuple[bytes, Info] | bytes | bytearray | memoryview | AsyncIterator[bytes]: ...
    async def read_stream(
        self,
        address: str,
        if_match: str | None = None,
        range_start: int | None = None,
        range_end_inclusive: int | None = None,
        max_bytes: int | None = None,
    ) -> tuple[AsyncReadStream, Info]: ...
    async def write(
        self,
        address: str,
        data: bytes | bytearray | memoryview,
        if_dest_exists: Literal["overwrite", "fail", "match_etag"] = "overwrite",
        if_dest_etag: str | None = None,
        size_hint: int | None = None,
        user_metadata: dict[str, str] | None = None,
        message: str | None = None,
    ) -> Info: ...
    async def write_stream(
        self,
        address: str,
        data: bytes | bytearray | memoryview | AsyncIterator[bytes],
        if_dest_exists: Literal["overwrite", "fail", "match_etag"] = "overwrite",
        if_dest_etag: str | None = None,
        size_hint: int | None = None,
        user_metadata: dict[str, str] | None = None,
        message: str | None = None,
    ) -> Info: ...
    async def copy(
        self,
        source: str,
        destination: str,
        if_source: str | None = None,
        if_dest_exists: Literal["overwrite", "fail", "match_etag"] = "overwrite",
        if_dest_etag: str | None = None,
        message: str | None = None,
    ) -> Info: ...
    async def rename(
        self,
        source: str,
        destination: str,
        if_source: str | None = None,
        if_dest_exists: Literal["overwrite", "fail", "match_etag"] = "overwrite",
        if_dest_etag: str | None = None,
        message: str | None = None,
    ) -> None: ...
    async def update_metadata(
        self,
        address: str,
        if_match: str | None = None,
        allow_rewrite_emulation: bool = False,
        user_metadata_set: dict[str, str] | None = None,
        user_metadata_remove: list[str] | None = None,
        message: str | None = None,
    ) -> Info: ...
    async def create_directory(self, address: str) -> Info: ...
    async def delete_directory(self, address: str) -> None: ...
    async def list(
        self,
        prefix: str,
        recursive: bool = False,
        fields: int = 0,
        versioned_address: bool = False,
        max_results: int | None = None,
    ) -> Listing: ...
    async def list_stream(
        self,
        prefix: str,
        recursive: bool = False,
        fields: int = 0,
        versioned_address: bool = False,
    ) -> AsyncIterator[Info]: ...
    async def delete(self, address: str, if_match: str | None = None) -> None: ...
    async def materialize(
        self,
        address: str,
        if_match: str | None = None,
        range_start: int | None = None,
        range_end_inclusive: int | None = None,
        max_bytes: int | None = None,
    ) -> LocalDelegate: ...
    async def check_access(
        self,
        address: str,
        read: bool = False,
        write: bool = False,
        delete: bool = False,
        update_metadata: bool = False,
    ) -> AccessDecision: ...
    async def list_versions(
        self,
        address: str,
        max_results: int | None = None,
    ) -> Listing: ...
    async def get_latest_version(
        self,
        address: str,
        if_match: str | None = None,
        range_start: int | None = None,
        range_end_inclusive: int | None = None,
        max_bytes: int | None = None,
    ) -> Info: ...
    async def probe(self, target: str, request: ConnectionRequest) -> Connection: ...
    async def watch_directory(
        self,
        prefix: str,
        recursive: bool = False,
        include_metadata_changes: bool = True,
        poll_interval_seconds: float = 1.0,
    ) -> AsyncIterator[ChangeEvent]: ...


@type_check_only
class _BuiltLayer(LayerBase):
    async def read(
        self,
        address: str,
        if_match: str | None = None,
        range_start: int | None = None,
        range_end_inclusive: int | None = None,
        max_bytes: int | None = None,
    ) -> tuple[bytes, Info]: ...
    async def list_stream(
        self,
        prefix: str,
        recursive: bool = False,
        fields: int = 0,
        versioned_address: bool = False,
    ) -> AsyncInfoStream: ...
    async def watch_directory(
        self,
        prefix: str,
        recursive: bool = False,
        include_metadata_changes: bool = True,
        poll_interval_seconds: float = 1.0,
    ) -> AsyncChangeEventStream: ...


class Stack:
    # A credential callback may return None to decline a (backend, principal)
    # pair: the chain reports Unavailable and the connection stays
    # credential-less (kind-selective callbacks).
    def __new__(
        cls,
        root: str | None = None,
        interactive_auth_capability: int | None = None,
        credential_cache_durability: int | None = None,
        credential_callback: Callable[
            [str, str],
            Awaitable[Mapping[str, Any] | None] | Mapping[str, Any] | None,
        ]
        | None = None,
        credential_callback_name: str | None = None,
        principal_id: str | None = None,
        allow_test_plugins: bool = False,
        product_name: str | None = None,
        product_version: str | None = None,
        persistence_id: str | None = None,
    ) -> Stack: ...
    # StackConfig stays opaque and declares the terminal graph: graph mutators raise.
    # With path=None, resolution matches the CLI; only with_registry may compose.
    @staticmethod
    def from_config(
        path: str | os.PathLike[str] | None = None,
        *,
        toml: str | None = None,
        allow_test_plugins: bool = False,
    ) -> Stack: ...
    # Each graph mutator below raises InvalidArgumentError on a from_config composer.
    def layer(self, layer: LayerBase) -> Stack: ...
    def backend(self, layer: LayerBase) -> Stack: ...
    def wrapper(self, layer: LayerBase) -> Stack: ...
    def router(self, layer: LayerBase) -> Stack: ...
    def with_registry(self, registry: PluginRegistry) -> Stack: ...
    def connection(self, target: str, request: ConnectionRequest) -> Stack: ...
    # `loop` defaults to the caller's running loop. PyO3 renders the `None`
    # default of a raw-identifier parameter as `...` in `__text_signature__`,
    # so the stub must mirror that to satisfy the stub-drift gate.
    async def build(self, loop: asyncio.AbstractEventLoop | None = ...) -> _BuiltLayer: ...
