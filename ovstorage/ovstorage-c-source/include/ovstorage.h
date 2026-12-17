/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * ovstorage library C ABI.
 *
 * Hand-maintained. This is the header for the C implementation in
 * ../src, and the two are edited together: adding, changing or removing
 * a declaration here means changing that implementation, and the
 * link-completeness gate fails if a function declared here is never
 * defined there.
 *
 * No tool regenerates this file; edit it directly. Keep the existing
 * shape -- one declaration per function, with the return type and name
 * on the first line at column zero -- because the completeness gate
 * parses this file to build its expected symbol set.
 *
 * ovstorage_plugin.h is NOT hand-maintained. It is generated from the
 * ovstorage-plugin crate and byte-copied here, because plugins are
 * prebuilt cdylibs loaded at runtime and both sides must agree on
 * layout. Do not edit that file; edit the crate and regenerate.
 */


#ifndef OVSTORAGE_H
#define OVSTORAGE_H

/** Check this macro before using verb-first names, _t typedefs or uppercase
 * enum constants across source drops. The feature macros below establish only
 * that an operation or field exists. Without OVSTORAGE_HAS_VERB_FIRST_NAMES,
 * use its original spelling under the corresponding feature guard. */
#define OVSTORAGE_HAS_VERB_FIRST_NAMES 1

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "ovstorage_plugin.h"

/** Use #ifdef to probe for if_match_etag, has_max_bytes, and max_bytes on
 * ovstorage_read_options_t when also building against an older drop. */
#define OVSTORAGE_HAS_READ_PRECONDITIONS 1

/** Use #ifdef to probe for ovstorage_read_into when also building against an
 * older drop. */
#define OVSTORAGE_HAS_READ_INTO 1

/** Use #ifdef to probe for checkpoint_message on ovstorage_write_options_t when
 * also building against an older drop. */
#define OVSTORAGE_HAS_WRITE_CHECKPOINT_MESSAGE 1

/** Probe for delegate pinning. Use ovstorage_is_local_delegate_pinned with
 * OVSTORAGE_HAS_VERB_FIRST_NAMES, otherwise ovstorage_local_delegate_is_pinned. */
#define OVSTORAGE_HAS_LOCAL_DELEGATE_IS_PINNED 1

/** Use #ifdef to probe for reads_in_place on ovstorage_root_info_t when also
 * building against an older drop. */
#define OVSTORAGE_HAS_ROOT_INFO_READS_IN_PLACE 1

/** Use #ifdef to probe for case_insensitive on ovstorage_root_info_t when also
 * building against an older drop. */
#define OVSTORAGE_HAS_ROOT_INFO_CASE_INSENSITIVE 1

/** Probe for credential authority support. For example, use
 * ovstorage_get_access_token with OVSTORAGE_HAS_VERB_FIRST_NAMES, otherwise
 * ovstorage_token_for. The same spelling rule applies to initialization,
 * token events and the connection type. */
#define OVSTORAGE_HAS_CREDENTIAL_AUTHORITY 1

/** Use #ifdef to probe for ovstorage_watch_connections when also building
 * against an older drop. */
#define OVSTORAGE_HAS_WATCH_CONNECTIONS 1

/**
 * Release identity of this source drop.
 *
 * These macros carry the workspace release the drop was cut from, so a
 * consumer that vendors the sources can tell at compile time which release
 * it has — and, through `ovstorage_get_version` below, ask another separately
 * compiled copy at run time. They equal the crate `CARGO_PKG_VERSION` the
 * release stamps; a header-drift gate fails a release that restamps the
 * crate but not these macros.
 */
#define OVSTORAGE_VERSION_MAJOR 0
#define OVSTORAGE_VERSION_MINOR 5
#define OVSTORAGE_VERSION_PATCH 0

/**
 * Coarse status every C entry point reports.
 *
 * The values are additive, stable ABI: an existing discriminant is never
 * renumbered or reused, and new statuses only ever append after the
 * highest non-`Internal` value. A newer library may therefore return a
 * status an older caller does not know; callers MUST treat an
 * unrecognized value as `OVSTORAGE_STATUS_INTERNAL`-equivalent (a server-side,
 * non-retryable failure). Route retry decisions through
 * `ovstorage_is_status_retryable` rather than a hand-rolled list so
 * newly appended retryable statuses classify correctly.
 */
typedef enum OvStorage_Status {
  OVSTORAGE_STATUS_OK = 0,
  /**
   * An object, route, or required configuration was not found. The C status
   * surface intentionally folds plugin `NotConfigured` errors into this
   * coarse bucket. For plugin-originated errors, `ovstorage_get_error_code_name`
   * preserves the plugin's finer name. Errors minted by the C host carry
   * only the coarse name `"NotFound"`; consult the operation context and
   * `ovstorage_error_t::message` for their concrete cause. The name alone does
   * not establish object absence, particularly for setup failures.
   */
  OVSTORAGE_STATUS_NOT_FOUND = 1,
  OVSTORAGE_STATUS_ALREADY_EXISTS = 2,
  OVSTORAGE_STATUS_PERMISSION_DENIED = 3,
  OVSTORAGE_STATUS_PRECONDITION_FAILED = 4,
  OVSTORAGE_STATUS_CONFLICT = 5,
  OVSTORAGE_STATUS_DIRECTORY_NOT_EMPTY = 6,
  OVSTORAGE_STATUS_UNSUPPORTED = 7,
  OVSTORAGE_STATUS_INVALID_ARGUMENT = 8,
  OVSTORAGE_STATUS_OBJECT_MODIFIED = 9,
  OVSTORAGE_STATUS_NO_ROUTE = 10,
  OVSTORAGE_STATUS_TRANSIENT = 11,
  OVSTORAGE_STATUS_CANCELLED = 12,
  /**
   * The underlying plugin error was `IncompatibleType`. Any entry point
   * whose operation fails with that error surfaces this status;
   * `ovstorage_import_handle` is the primary producer — a foreign handle
   * whose vtable header is undersized, or whose `abi_version` this build
   * does not support, fails the ABI handshake with it.
   */
  OVSTORAGE_STATUS_INCOMPATIBLE_TYPE = 13,
  /**
   * A quota or capacity limit was hit. Retryable, typically after
   * backoff — see `ovstorage_is_status_retryable`. Caller read-cap
   * overflows report `OVSTORAGE_STATUS_READ_CAP_EXCEEDED`.
   */
  OVSTORAGE_STATUS_RESOURCE_EXHAUSTED = 14,
  /**
   * A compound operation committed one stage durably and then failed a
   * later one. The caller's state is neither "it happened" nor "it did
   * not happen": re-issuing the whole operation can be wasteful or
   * destructive, and rolling it back can destroy committed data.
   *
   * Distinct from `OVSTORAGE_STATUS_INTERNAL` because the remedies
   * differ. Not retryable — see `ovstorage_is_status_retryable`. Which
   * stage committed and what a rollback would do are carried in the
   * plugin-level `OvStoragePlugin_ErrorContextV1` partial slot; this
   * host surface reports the status and the code name only.
   */
  OVSTORAGE_STATUS_PARTIAL_COMPLETION = 15,
  /**
   * The host refused to load or use a plugin: it declared itself
   * `test_only` where test plugins are not allowed, or it was otherwise
   * rejected by policy before any of its code ran.
   *
   * Distinct from `OVSTORAGE_STATUS_INTERNAL` because nothing failed —
   * the refusal is the host's own decision and the remedy is a
   * configuration change, not a retry. Distinct from
   * `OVSTORAGE_STATUS_PERMISSION_DENIED`, which is a backend's answer
   * about an object. Not retryable — see `ovstorage_is_status_retryable`.
   */
  OVSTORAGE_STATUS_PLUGIN_REJECTED = 16,
  /**
   * The caller's read cap (`max_bytes`) was exceeded. This failure is
   * deterministic, so it is not retryable — see
   * `ovstorage_is_status_retryable`.
   *
   * Distinct from `OVSTORAGE_STATUS_RESOURCE_EXHAUSTED`, which reports
   * retryable throttling or quota limits such as an HTTP 429. Raise the
   * cap, narrow the range, or stream the data with a larger or unset cap.
   */
  OVSTORAGE_STATUS_READ_CAP_EXCEEDED = 17,
  /**
   * `ovstorage_initialize_auth_substrate_with_authority` found the process-global
   * auth substrate already initialized — by an earlier explicit call, or by
   * `ovstorage_load_plugin`'s auto-initialization — and minted no credential
   * authority. The substrate stays as it is. Not retryable — see
   * `ovstorage_is_status_retryable`.
   */
  OVSTORAGE_STATUS_ALREADY_INITIALIZED = 18,
  OVSTORAGE_STATUS_INTERNAL = 255,
} ovstorage_status_t;

typedef enum OvStorage_ObjectKind {
  OVSTORAGE_OBJECT_KIND_FILE = 0,
  OVSTORAGE_OBJECT_KIND_DIRECTORY = 1,
  OVSTORAGE_OBJECT_KIND_DIRECTORY_MARKER = 2,
  OVSTORAGE_OBJECT_KIND_DIRECTORY_INFERRED = 3,
} ovstorage_object_kind_t;

/**
 * Backend declaration of how an object's etag may be trusted.
 *
 * `UNSPECIFIED` makes no strength promise and must be treated as `WEAK` by
 * callers making trust decisions. `STRONG` declares that the etag identifies
 * the exact object bytes; `WEAK` declares only a weaker equivalence chosen by
 * the backend.
 */
typedef enum OvStorage_EtagStrength {
  OVSTORAGE_ETAG_STRENGTH_UNSPECIFIED = 0,
  OVSTORAGE_ETAG_STRENGTH_STRONG = 1,
  OVSTORAGE_ETAG_STRENGTH_WEAK = 2,
} ovstorage_etag_strength_t;

typedef enum OvStorage_ConfigValueKind {
  OVSTORAGE_CONFIG_VALUE_KIND_STRING = 0,
  OVSTORAGE_CONFIG_VALUE_KIND_INT = 1,
  OVSTORAGE_CONFIG_VALUE_KIND_BOOL = 2,
  /**
   * Reserialized TOML payload (a nested table or array of tables).
   * The plugin reading the value parses the string with its own
   * TOML deserializer.
   */
  OVSTORAGE_CONFIG_VALUE_KIND_TOML = 3,
} ovstorage_config_value_kind_t;

typedef enum OvStorage_VersionListOrder {
  OVSTORAGE_VERSION_LIST_ORDER_NEWEST = 0,
  OVSTORAGE_VERSION_LIST_ORDER_OLDEST = 1,
  OVSTORAGE_VERSION_LIST_ORDER_UNORDERED = 2,
} ovstorage_version_list_order_t;

typedef enum OvStorage_ConnectionSourceKind {
  OVSTORAGE_CONNECTION_SOURCE_KIND_STATIC = 0,
  OVSTORAGE_CONNECTION_SOURCE_KIND_RUNTIME = 1,
  OVSTORAGE_CONNECTION_SOURCE_KIND_BROKER_DELIVERED = 2,
} ovstorage_connection_source_kind_t;

typedef enum OvStorage_ConfigLayer {
  OVSTORAGE_CONFIG_LAYER_PROGRAMMATIC = 0,
  OVSTORAGE_CONFIG_LAYER_ENV = 1,
  OVSTORAGE_CONFIG_LAYER_PROJECT = 2,
  OVSTORAGE_CONFIG_LAYER_USER = 3,
  OVSTORAGE_CONFIG_LAYER_MACHINE = 4,
} ovstorage_config_layer_t;

typedef enum OvStorage_ConnectionAuthStateKind {
  OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AUTHENTICATED = 0,
  OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AWAITING_AUTH = 1,
  OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AUTH_FAILED = 2,
  OVSTORAGE_CONNECTION_AUTH_STATE_KIND_ANONYMOUS = 3,
} ovstorage_connection_auth_state_kind_t;

/**
 * Why a connection is awaiting authentication. The remedies differ per
 * variant — `NeverAuthenticated` wants a first sign-in, `RefreshTokenRevoked`
 * wants the operator to re-grant, `BackendUnreachable` wants a retry — so a
 * caller that collapses them to "needs auth" prompts a user who cannot fix
 * anything. `Unknown` carries a free-form string in
 * `awaiting_auth_unknown_details`.
 */
typedef enum OvStorage_AuthReason {
  OVSTORAGE_AUTH_REASON_NEVER_AUTHENTICATED = 0,
  OVSTORAGE_AUTH_REASON_REFRESH_TOKEN_EXPIRED = 1,
  OVSTORAGE_AUTH_REASON_REFRESH_TOKEN_REVOKED = 2,
  OVSTORAGE_AUTH_REASON_CREDENTIALS_ROTATED = 3,
  OVSTORAGE_AUTH_REASON_MANUALLY_REQUESTED = 4,
  OVSTORAGE_AUTH_REASON_BACKEND_UNREACHABLE = 5,
  OVSTORAGE_AUTH_REASON_UNKNOWN = 6,
} ovstorage_auth_reason_t;

/**
 * Whether a root can serve efficient random-access range reads. Mirrors
 * the plugin ABI's `OvStoragePlugin_RangeReadStrategy` discriminants.
 */
typedef enum OvStorage_RangeReadStrategy {
  /** The backend serves ranges directly. */
  OVSTORAGE_RANGE_READ_STRATEGY_NATIVE = 0,
  /** Ranges are served through a local cache that fills on demand. */
  OVSTORAGE_RANGE_READ_STRATEGY_CACHED_READ_THROUGH = 1,
  /** A range requires materializing the whole object first. */
  OVSTORAGE_RANGE_READ_STRATEGY_MATERIALIZE_ONLY = 2,
  /** Random access is not available at any cost. */
  OVSTORAGE_RANGE_READ_STRATEGY_UNSUPPORTED = 3,
} ovstorage_range_read_strategy_t;

/**
 * How a client secures the channel to a service endpoint. Mirrors the plugin
 * ABI's `OvStoragePlugin_TransportSecurity` discriminants.
 */
typedef enum OvStorage_TransportSecurity {
  /** TLS, except on a loopback endpoint. */
  OVSTORAGE_TRANSPORT_SECURITY_DEFAULT = 0,
  /** TLS always. */
  OVSTORAGE_TRANSPORT_SECURITY_REQUIRED = 1,
  /** No TLS. */
  OVSTORAGE_TRANSPORT_SECURITY_PLAINTEXT = 2,
} ovstorage_transport_security_t;

/**
 * Where a service entry comes from. Provenance only; it does not rank
 * entries. Mirrors the plugin ABI's `OvStoragePlugin_ServiceSource`.
 */
typedef enum OvStorage_ServiceSource {
  /** Found by the backend's own discovery (a services document). */
  OVSTORAGE_SERVICE_SOURCE_DISCOVERED = 0,
  /* 1 is unassigned and stays unused. */
  /** Declared by the stack owner's configuration. */
  OVSTORAGE_SERVICE_SOURCE_DECLARED = 2,
} ovstorage_service_source_t;

typedef enum OvStorage_AuthEventKind {
  OVSTORAGE_AUTH_EVENT_KIND_OPEN_BROWSER = 0,
  OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE = 1,
  OVSTORAGE_AUTH_EVENT_KIND_PROGRESS = 2,
  OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED = 3,
  OVSTORAGE_AUTH_EVENT_KIND_FAILED = 4,
  OVSTORAGE_AUTH_EVENT_KIND_CANCELLED = 5,
  /** A connection's access token changed; only `ovstorage_watch_tokens`
   * delivers it. */
  OVSTORAGE_AUTH_EVENT_KIND_TOKEN_CHANGED = 6,
} ovstorage_auth_event_kind_t;

/** Why a connection's access token changed. */
typedef enum OvStorage_TokenChangeReason {
  /** The connection holds a new access token: first sign-in, refresh,
   * re-sign-in, or a credential update. */
  OVSTORAGE_TOKEN_CHANGE_REASON_ROTATED = 0,
  /** The connection no longer holds an access token: sign-out, removal,
   * replacement, or a rejected refresh that parked the connection. */
  OVSTORAGE_TOKEN_CHANGE_REASON_REVOKED = 1,
} ovstorage_token_change_reason_t;

typedef enum OvStorage_ChangeKind {
  OVSTORAGE_CHANGE_KIND_CREATED = 0,
  OVSTORAGE_CHANGE_KIND_MODIFIED = 1,
  OVSTORAGE_CHANGE_KIND_DELETED = 2,
  OVSTORAGE_CHANGE_KIND_METADATA_CHANGED = 3,
} ovstorage_change_kind_t;

typedef enum OvStorage_BackendChangeEventKind {
  OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OBJECT = 0,
  OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_LAPSED = 1,
  /** The backend watch is established and subsequent events are covered. */
  OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OPENED = 2,
} ovstorage_backend_change_event_kind_t;

typedef enum OvStorage_ConnectionChangeKind {
  OVSTORAGE_CONNECTION_CHANGE_KIND_SNAPSHOT = 0,
  OVSTORAGE_CONNECTION_CHANGE_KIND_ADDED = 1,
  /** Includes authentication-state transitions. */
  OVSTORAGE_CONNECTION_CHANGE_KIND_UPDATED = 2,
  OVSTORAGE_CONNECTION_CHANGE_KIND_REMOVED = 3,
} ovstorage_connection_change_kind_t;

/**
 * How much interactive-auth machinery the caller can drive, mapped onto
 * the core `InteractiveAuthCapability`.
 */
typedef enum OvStorage_InteractiveAuthCapability {
  /**
   * No interactive auth (CI / sandboxed): the flow must succeed
   * non-interactively or fail.
   */
  OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_NONE = 0,
  /**
   * Cross-device flows only (device code), no local redirect listener.
   */
  OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_HEADLESS = 1,
  /**
   * Full browser flow with a local redirect listener.
   */
  OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_BROWSER = 2,
} ovstorage_interactive_auth_capability_t;

typedef enum OvStorage_AddressVisibility {
  OVSTORAGE_ADDRESS_VISIBILITY_VISIBLE = 0,
  OVSTORAGE_ADDRESS_VISIBILITY_HIDDEN = 1,
  OVSTORAGE_ADDRESS_VISIBILITY_SUPPRESSED = 2,
} ovstorage_address_visibility_t;

typedef enum OvStorage_RouteSourceKind {
  OVSTORAGE_ROUTE_SOURCE_KIND_STATIC = 0,
  OVSTORAGE_ROUTE_SOURCE_KIND_CONNECTION_CONTRIBUTED = 1,
  OVSTORAGE_ROUTE_SOURCE_KIND_BROKER_DELIVERED = 2,
  OVSTORAGE_ROUTE_SOURCE_KIND_ALIAS = 3,
} ovstorage_route_source_kind_t;

typedef enum OvStorage_AliasSourceKind {
  OVSTORAGE_ALIAS_SOURCE_KIND_STATIC = 0,
  OVSTORAGE_ALIAS_SOURCE_KIND_RUNTIME = 1,
  OVSTORAGE_ALIAS_SOURCE_KIND_BROKER_DELIVERED = 2,
} ovstorage_alias_source_kind_t;

typedef enum OvStorage_AliasStateKind {
  OVSTORAGE_ALIAS_STATE_KIND_LIVE = 0,
  OVSTORAGE_ALIAS_STATE_KIND_DANGLING = 1,
  OVSTORAGE_ALIAS_STATE_KIND_CHAIN_TOO_LONG = 2,
} ovstorage_alias_state_kind_t;

/** Owned authentication-event snapshot; its active payload is selected by `kind`. */
typedef struct OvStorage_AuthEvent ovstorage_auth_event_t;

/**
 * The stack owner's capability to read access tokens. Minted at most once
 * per ovstorage copy by `ovstorage_initialize_auth_substrate_with_authority`, owned
 * by the library for the process lifetime and never freed.
 *
 * The authority is a per-copy convention for one documented read path, not a
 * boundary against code in the same process. A handle is accepted only by
 * the copy that minted it, but a layer handle does not gate it: another
 * ovstorage copy that is lent a handle (through `ovstorage_export_handle` /
 * `ovstorage_import_handle`) and has not initialized its own substrate can
 * mint its own authority and read tokens through the lent handle.
 */
typedef struct OvStorage_CredentialAuthority ovstorage_credential_authority_t;

typedef struct OvStorage_CancelToken ovstorage_cancel_token_t;

/**
 * Opaque config-value handle. Built via `ovstorage_create_config_value_from_*`;
 * freed via `ovstorage_destroy_config_value` (or consumed by
 * `ovstorage_add_config_to_connection_request`).
 */
typedef struct OvStorage_ConfigValue ovstorage_config_value_t;

/** Owned immutable connection snapshot. */
typedef struct OvStorage_Connection ovstorage_connection_t;

/** Owned list of contiguous borrowed `Connection` items. */
typedef struct OvStorage_ConnectionList ovstorage_connection_list_t;

/**
 * Opaque connection-request builder. Built with
 * `ovstorage_create_connection_request` + per-field setters; consumed
 * by `ovstorage_add_connection_to_stack` (build-time) or
 * `ovstorage_add_connection` / `ovstorage_replace_connection` (runtime).
 * These verbs take the builder through a
 * `ovstorage_connection_request_t **` slot and NULL that slot exactly when
 * they take ownership, so the caller always finishes with one
 * unconditional `ovstorage_destroy_connection_request` on whatever the
 * slot still holds.
 */
typedef struct OvStorage_ConnectionRequest ovstorage_connection_request_t;

/** Owned immutable object-information snapshot. */
typedef struct OvStorage_Info ovstorage_info_t;

/**
 * The kinds a plugin advertises, returned by `ovstorage_inspect_plugin`.
 */
typedef struct OvStorage_KindDescriptorList ovstorage_kind_descriptor_list_t;

/**
 * A built, immutable Stack root plus the runtime its ops dispatch on.
 */
typedef struct OvStorage_LayerHandle ovstorage_layer_handle_t;

/**
 * A local file standing in for an object, delivered by
 * `ovstorage_read_local_file`. Its path names a file the caller may open
 * directly; `ovstorage_is_local_delegate_pinned` says which of two
 * guarantees covers that file while the delegate is held.
 *
 * Pinned. The producing layer attached a lease (a cache hit, for
 * example). Until the delegate is destroyed, ovstorage itself never
 * unlinks, renames over, truncates or writes the file at its path, and the
 * file's bytes match the delegate's info (size, etag). The info describes
 * the object the file holds a copy of: its modification time, when
 * present, is the object's, not the file's own. The path may be
 * opened, and memory-mapped read-only, for that whole lifetime. Processes
 * outside ovstorage that modify a cache directory are outside this
 * contract, and so is a second cache index over the same cache root: the
 * guarantee assumes one index per root. One case is documented where the
 * guarantee can lapse: a hub-cache delegate whose lease the hub dropped on
 * a reconnect and could not re-acquire (logged at warn and counted in
 * `ovstorage_hub_cache_lease_lost_total`). Re-acquiring a lease checks that
 * the hub hands back the same file (identity, size, modification time) and
 * re-reads its bytes only for a key that names a digest, so for any other
 * key a same-length rewrite in place by a writer outside the hub, during
 * the reconnect, would go unseen; see the hub_cache notes in the
 * configuration guide.
 *
 * Unpinned. No lease is attached (the file backend, and a cache that passes
 * an inner layer's delegate through). The path names the live source file:
 * valid when handed out, but any other writer may replace or modify it.
 * ovstorage's own writes replace the file atomically by rename. A mapping
 * of it carries the usual hazards: a SIGBUS if the file is truncated
 * underneath it, and on Windows a live mapping makes ovstorage's own
 * replace of that file fail until the mapping is released.
 *
 * A producer that attaches a lease takes on the pinned guarantee for the
 * file it names, for as long as the lease is held.
 */
typedef struct OvStorage_LocalDelegate ovstorage_local_delegate_t;

/**
 * A loaded plugin cdylib's factories. Holding this keeps the cdylib
 * mapped; drop it only after the registry and built Stack are done with it.
 */
typedef struct OvStorage_Plugin ovstorage_plugin_t;

/**
 * `kind` → factory registry seeded with the built-in factories and
 * extended by `ovstorage_add_plugin_to_registry`.
 */
typedef struct OvStorage_Registry ovstorage_registry_t;

/** Owned immutable address-root snapshot. */
typedef struct OvStorage_RootInfo ovstorage_root_info_t;

/** Owned list of contiguous borrowed `RootInfo` items. */
typedef struct OvStorage_RootInfoList ovstorage_root_info_list_t;

/**
 * Opaque secret-bundle handle used by
 * `ovstorage_update_connection_credentials` to refresh an
 * existing connection's credentials.
 *
 * That call takes the bundle through an `ovstorage_secret_bundle_t **` slot
 * and NULLs the slot exactly when it takes ownership, so the caller
 * always finishes with one unconditional
 * `ovstorage_destroy_secret_bundle` on whatever the slot still holds.
 */
typedef struct OvStorage_SecretBundle ovstorage_secret_bundle_t;

/**
 * Opaque secret-value handle. Write-only: a secret value a host passes in
 * never flows back out across the C ABI. The one secret that leaves the
 * library is a connection's current access token, and only through the
 * credential authority (`ovstorage_get_access_token`), to whoever holds that
 * handle; refresh material never leaves it.
 *
 * Secret constructors copy their input bytes into a host-owned
 * zero-on-drop buffer; the caller may free input pointers as soon as
 * the constructor returns.
 */
typedef struct OvStorage_SecretValue ovstorage_secret_value_t;

/**
 * Mutable stack builder. A successful `ovstorage_build_stack` or
 * `ovstorage_build_stack_sync` consumes it.
 */
typedef struct OvStorage_Stack ovstorage_stack_t;

/**
 * Immutable parsed `[ovstorage]` Stack configuration. Created by an
 * `ovstorage_create_stack_config_from_*` loader and freed with
 * `ovstorage_destroy_stack_config`. Literal credentials remain resident for
 * this reusable handle's lifetime; prefer `${NAME}` environment references.
 */
typedef struct OvStorage_StackConfig ovstorage_stack_config_t;

typedef struct OvStorage_UpdateMetadataOptions ovstorage_update_metadata_options_t;

typedef struct OvStorage_Error {
  ovstorage_status_t code;
  char *message;
  /**
   * Machine-readable name supplied with this error: the finer plugin code
   * (e.g. `"BrokerUnavailable"`) for plugin-originated errors, or the coarse
   * status name for errors minted by the C host. NULL when no name is supplied.
   * Presence does not imply a finer identity. Points at a static string owned
   * by the library: it stays valid for the process lifetime, must not be
   * freed, and is read through `ovstorage_get_error_code_name`.
   */
  const char *code_name;
} ovstorage_error_t;

/**
 * Options for pinning the process-global auth substrate. A non-NULL options
 * pointer must set `auth_dir` and/or `credential_namespace`; setting both to
 * NULL is invalid. Repeating the same resolved directory and namespace is a
 * no-op, while changing either one after pinning returns
 * `OVSTORAGE_STATUS_UNSUPPORTED`.
 */
typedef struct OvStorage_InitAuthSubstrateOptions {
  /**
   * Borrowed non-empty C-string naming the absolute auth directory to pin.
   * NULL selects the default: `$OVSTORAGE_AUTH_DIR`, else the platform
   * per-user data directory plus `ovstorage/auth`, else a user-scoped
   * temporary fallback. An empty or relative explicit value, or an empty or
   * relative `$OVSTORAGE_AUTH_DIR`, is invalid: the store re-opens paths under
   * this directory for the life of the process, so it must not move with the
   * working directory. On Windows, drive-relative (`C:dir`) and root-relative
   * (`\dir`) forms are relative for this purpose.
   */
  const char *auth_dir;
  /**
   * Borrowed C-string naming the credential persistence namespace. NULL
   * selects `default`. A namespace is 1-64 bytes of `[A-Za-z0-9._-]` and
   * starts with an ASCII alphanumeric character. Its lowercase hexadecimal
   * byte encoding names the file `<auth_dir>/c-credentials/<stem>.creds`.
   *
   * Unrelated applications should pass distinct namespaces so they do not
   * collide. Sharing a namespace is how cooperating applications share
   * credentials.
   */
  const char *credential_namespace;
} ovstorage_init_auth_substrate_options_t;

/** Severity values emitted by plugin `HostCallbacks::log`. */
typedef enum OvStorage_PluginLogLevel {
  OVSTORAGE_PLUGIN_LOG_LEVEL_TRACE = 0,
  OVSTORAGE_PLUGIN_LOG_LEVEL_DEBUG = 1,
  OVSTORAGE_PLUGIN_LOG_LEVEL_INFO = 2,
  OVSTORAGE_PLUGIN_LOG_LEVEL_WARN = 3,
  OVSTORAGE_PLUGIN_LOG_LEVEL_ERROR = 4,
} ovstorage_plugin_log_level_t;

/**
 * Receives one plugin event that passes the configured threshold. `target` and
 * `message` are borrowed UTF-8 byte sequences and are valid only for this
 * call. The host serializes calls to this sink, including calls made by
 * concurrent plugin callbacks. A sink must not call back into ovstorage.
 */
typedef void (*ovstorage_plugin_log_sink_t)(void *sink_state,
                                            ovstorage_plugin_log_level_t level,
                                            const char *target,
                                            size_t target_len,
                                            const char *message,
                                            size_t message_len);

/**
 * Process-wide plugin-log routing. The sink and `sink_state` are borrowed and
 * must remain valid until this configuration is replaced or reset.
 */
typedef struct OvStorage_PluginLogOptions {
  ovstorage_plugin_log_level_t level;
  ovstorage_plugin_log_sink_t sink;
  void *sink_state;
} ovstorage_plugin_log_options_t;

/**
 * Embedder sink for plugin metrics. Instrument handles are runtime-assigned,
 * non-zero, and stable for the lifetime of this runtime copy. Every pointer
 * argument is borrowed for the call; copy any descriptor or label data kept
 * after returning. Label keys and values are `OvStoragePlugin_Str` byte
 * sequences, not NUL-terminated strings. `labels` is NULL when `label_count`
 * is zero. The runtime drops non-finite values and updates with a NULL
 * label array and a non-zero label count before calling the sink.
 */
typedef struct OvStorage_PluginMetricsSink {
  /**
   * Size of the table the embedder built against. The runtime reads only
   * slots fully covered by `struct_size`. An uncovered or NULL
   * `register_instrument` accepts every instrument; an uncovered or NULL
   * `add`, `observe`, or `set` drops that kind of measurement.
   */
  size_t struct_size;
  /**
   * Accept or refuse an instrument for this sink. `descriptor` and its
   * pointer-backed fields are borrowed for the call. `descriptor->kind` is
   * an `OvStoragePlugin_InstrumentKindV1` value; return false for unknown
   * kinds or to refuse an instrument. The runtime then drops its values for
   * this sink without calling registration again. A histogram with NULL
   * `histogram_advice` should be refused unless the host supplies a View.
   */
  bool (*register_instrument)(void *sink_state,
                              uint64_t instrument,
                              const OvStoragePlugin_InstrumentDescriptorV1 *descriptor);
  /**
   * Counter or up-down-counter add. Counter instruments never receive
   * negative values. Labels are borrowed for the call; `trace_context` is
   * reserved and always NULL.
   */
  void (*add)(void *sink_state,
              uint64_t instrument,
              double value,
              const OvStoragePlugin_MetricLabelV1 *labels,
              size_t label_count,
              const void *trace_context);
  /**
   * Histogram observation. Labels are borrowed for the call;
   * `trace_context` is reserved and always NULL.
   */
  void (*observe)(void *sink_state,
                  uint64_t instrument,
                  double value,
                  const OvStoragePlugin_MetricLabelV1 *labels,
                  size_t label_count,
                  const void *trace_context);
  /** Gauge set. Labels are borrowed for the call. */
  void (*set)(void *sink_state,
              uint64_t instrument,
              double value,
              const OvStoragePlugin_MetricLabelV1 *labels,
              size_t label_count);
} ovstorage_plugin_metrics_sink_t;

/**
 * Plugin-metrics routing for this runtime copy. The sink table is copied;
 * `sink_state` is borrowed until this configuration is replaced or reset.
 */
typedef struct OvStorage_PluginMetricsOptions {
  const ovstorage_plugin_metrics_sink_t *sink;
  void *sink_state;
} ovstorage_plugin_metrics_options_t;

typedef struct OvStorage_AccessOps {
  bool read;
  bool write;
  bool delete_;
  bool update_metadata;
} ovstorage_access_ops_t;

typedef struct OvStorage_AccessDecision {
  bool allowed;
  ovstorage_access_ops_t denied_ops;
  char *reason; /* NULL when absent. */
} ovstorage_access_decision_t;

/**
 * An owned byte buffer, released with `ovstorage_destroy_bytes`. `data` is
 * read-only: on a whole-object `ovstorage_read_bytes` of a local or cached
 * file it may point into a read-only mapping of that file (see
 * `ovstorage_read_bytes`), and writing through it faults. `data` stays valid
 * until `ovstorage_destroy_bytes`. `free_ctx` is opaque to callers, except
 * that a caller building a chunk for `ovstorage_write_stream` sets it to a
 * `malloc` pointer, or NULL, which the library releases with `free`.
 */
typedef struct OvStorage_Bytes {
  const uint8_t *data;
  size_t len;
  void *free_ctx;
} ovstorage_bytes_t;

/**
 * Metadata requested from stat or for each listing entry. Combine fields
 * with bitwise OR. Zero requests basic information. A backend may return
 * additional fields.
 */
typedef uint32_t ovstorage_info_fields_t;

/** Object size in bytes. */
#define OVSTORAGE_INFO_FIELD_SIZE 0x1u
/** Object modification time. */
#define OVSTORAGE_INFO_FIELD_MTIME 0x2u
/** Entity tag and its strength. */
#define OVSTORAGE_INFO_FIELD_ETAG 0x4u
/** Object version identifier. */
#define OVSTORAGE_INFO_FIELD_VERSION 0x8u
/** The `content-type` entry in system metadata. */
#define OVSTORAGE_INFO_FIELD_CONTENT_TYPE 0x10u
/** The caller's effective permissions on the object. */
#define OVSTORAGE_INFO_FIELD_PERMISSIONS 0x20u
/** The user metadata map. */
#define OVSTORAGE_INFO_FIELD_USER_METADATA 0x40u
/** The entire system metadata map, including content type. */
#define OVSTORAGE_INFO_FIELD_SYSTEM_METADATA 0x90u
/** Object checksums. */
#define OVSTORAGE_INFO_FIELD_CHECKSUMS 0x100u
/** The principal that last modified the object. */
#define OVSTORAGE_INFO_FIELD_MODIFIED_BY 0x200u
/** All defined metadata fields. */
#define OVSTORAGE_INFO_FIELDS_ALL 0x3ffu

typedef struct OvStorage_StatOptions {
  /**
   * Zero-initialize the options and assign `fields` by name. A positional
   * initializer with `true` in this slot requests only OVSTORAGE_INFO_FIELD_SIZE.
   */
  ovstorage_info_fields_t fields;
  /**
   * Ask for `ovstorage_info_t::versioned_address` even when the lookup costs
   * extra work. When false, a backend supplies the pin only when it already has it.
   */
  bool versioned_address;
} ovstorage_stat_options_t;

typedef void (*ovstorage_info_callback_t)(ovstorage_status_t status,
                                          ovstorage_info_t *info,
                                          const ovstorage_error_t *error,
                                          void *user_data);

typedef struct OvStorage_ReadOptions {
  bool has_range;
  uint64_t range_start;
  bool has_range_end;
  uint64_t range_end_inclusive;
  /** Expected opaque ETag from stat or write; NULL leaves the read unpinned.
   * Non-NULL values must be nonempty UTF-8. The entry point copies the value
   * before returning, so the caller need not retain it until completion.
   * For a direct GET, the HTTP plugin compares the pin only when the response
   * carries a nonempty normalized ETag. A mismatch or an initial HTTP 412
   * completes the read with OVSTORAGE_STATUS_PRECONDITION_FAILED.
   * Some origins send ETag on HEAD but omit it on GET. When a successful
   * direct GET omits the ETag, the read returns the bytes with
   * ovstorage_info_t::etag set to NULL. In that case, the caller compares mtime,
   * when available, with its earlier stat. Compare size only when the response
   * supplies the whole-object length. Other backends may
   * require a validator. For example, a pinned redirect read can fail with
   * OVSTORAGE_STATUS_PRECONDITION_FAILED if a required custom header is missing. */
  const char *if_match_etag;
  /** Host-side cap on the bytes ovstorage_read_bytes buffers and
   * ovstorage_read_stream delivers. Over the cap, read_bytes fails with
   * OVSTORAGE_STATUS_READ_CAP_EXCEEDED and no bytes; read_stream ends with
   * that error in place of the chunk that would cross the cap. A payload
   * exactly at the cap succeeds. This error is not retryable. The cap
   * measures the ranged payload. ovstorage_read_into applies the smaller
   * of this cap and its dst_len.
   * ovstorage_read_local_file and ovstorage_get_latest_version only forward
   * it to the Layer. When has_max_bytes is false, max_bytes is ignored,
   * so a {0} initializer leaves reads uncapped. */
  bool has_max_bytes;
  uint64_t max_bytes;
} ovstorage_read_options_t;

typedef void (*ovstorage_read_bytes_callback_t)(ovstorage_status_t status,
                                                ovstorage_bytes_t bytes,
                                                ovstorage_info_t *info,
                                                const ovstorage_error_t *error,
                                                void *user_data);

typedef void (*ovstorage_read_stream_callback_t)(ovstorage_bytes_t chunk,
                                                 const ovstorage_error_t *error,
                                                 bool done,
                                                 void *user_data);

/** Completion of `ovstorage_read_into`. On `Ok`, `bytes_written` bytes of
 * the payload occupy the start of the caller's buffer and `info` is an owned
 * snapshot the callback releases with `ovstorage_destroy_info`. On any other
 * status `bytes_written` is 0, `info` is NULL, and the buffer's contents are
 * unspecified: a streamed payload can fail after writing a prefix. */
typedef void (*ovstorage_read_into_callback_t)(ovstorage_status_t status,
                                               size_t bytes_written,
                                               ovstorage_info_t *info,
                                               const ovstorage_error_t *error,
                                               void *user_data);

typedef void (*ovstorage_read_local_file_callback_t)(ovstorage_status_t status,
                                                     ovstorage_local_delegate_t *delegate,
                                                     const ovstorage_error_t *error,
                                                     void *user_data);

/**
 * Options common to `ovstorage_write`, `ovstorage_write_stream` and
 * `ovstorage_write_redirect`.
 *
 * `no_overwrite` and `if_match_etag` are the two spellings of a
 * destination precondition and are mutually exclusive: `no_overwrite`
 * means "fail if anything is there", `if_match_etag` means "fail unless
 * what is there is exactly this". Setting both is rejected with
 * `OVSTORAGE_STATUS_INVALID_ARGUMENT` rather than given a precedence,
 * because either precedence silently ignores half of what the caller
 * asked for.
 */
typedef struct OvStorage_WriteOptions {
  bool no_overwrite;
  bool has_size_hint;
  uint64_t size_hint;
  /**
   * NUL-terminated etag the destination must currently carry for the
   * write to proceed; NULL for no precondition. The etag is a
   * precondition, never a key: it is compared against whatever is at
   * `address`, and it does not name the object.
   *
   * Must be non-empty and valid UTF-8. An empty string is rejected
   * rather than treated as "no precondition", so a caller that
   * propagates an absent etag from `ovstorage_info_t::etag` as `""` gets
   * an error instead of an unconditional overwrite.
   *
   * `supports_if_match_write` in `ovstorage_capabilities_t` reports whether
   * a backend evaluates it. The host does not pre-screen on that bit: the
   * precondition is forwarded either way and the backend answers, because
   * capabilities are reported per root and a write may cross a Layer that
   * supplies semantics the backend beneath it lacks.
   */
  const char *if_match_etag;
  /**
   * NUL-terminated annotation for the version this write creates; NULL for
   * none. Must be valid UTF-8; an empty string is forwarded as an empty
   * message, distinct from NULL.
   *
   * A backend that versions objects records it as the version's message
   * (a Nucleus checkpoint message). A backend without that slot stores it as
   * user metadata under `x_ov_message` where it keeps user metadata, and
   * otherwise drops it: the message is droppable, so a backend that cannot
   * keep it never fails the write for it.
   */
  const char *checkpoint_message;
} ovstorage_write_options_t;

typedef enum OvStorage_WriteStreamStep {
  OVSTORAGE_WRITE_STREAM_STEP_CHUNK = 0,
  OVSTORAGE_WRITE_STREAM_STEP_END = 1,
  OVSTORAGE_WRITE_STREAM_STEP_ERROR = 2,
} ovstorage_write_stream_step_t;

typedef enum OvStorage_RedirectBodySourceKind {
  OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_EMPTY = 0,
  OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_USER_BYTES = 1,
  OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_INLINE = 2,
} ovstorage_redirect_body_source_kind_t;

/**
 * What a redirect's credential authorizes, declared by the backend that
 * minted it.
 *
 * The declaration is the only source of this answer: a signature scoped to
 * one object for five minutes and an account-wide one an operator pasted
 * into config are the same shape on the wire, so no inspection of the URL or
 * the headers recovers the difference. A caller uses the declaration to
 * decide whether the redirect may leave its own process.
 */
typedef enum OvStorage_RedirectCredential {
  /**
   * The minting backend does not know — it forwards an opaque credential it
   * did not construct. Callers treat this exactly as
   * `OVSTORAGE_REDIRECT_CREDENTIAL_CONNECTION`: an undeclared scope is not a
   * narrow one.
   */
  OVSTORAGE_REDIRECT_CREDENTIAL_UNSPECIFIED = 0,
  /**
   * The redirect carries no credential. Its target is fetchable by anyone
   * holding the URL, and handing it on discloses nothing.
   */
  OVSTORAGE_REDIRECT_CREDENTIAL_NONE = 1,
  /**
   * The credential authorizes this request and expires with the redirect: it
   * names the object and the method, and outlives neither.
   */
  OVSTORAGE_REDIRECT_CREDENTIAL_REQUEST = 2,
  /**
   * The credential authorizes the connection at large — objects this
   * redirect does not name, and time beyond its expiry.
   */
  OVSTORAGE_REDIRECT_CREDENTIAL_CONNECTION = 3,
} ovstorage_redirect_credential_t;

typedef struct OvStorage_Header {
  const char *name;
  const char *value;
} ovstorage_header_t;

/**
 * One borrowed redirect inside an owned `ovstorage_write_redirect_batch_t`.
 * Every pointer remains valid until the batch is destroyed. Before executing
 * a request, the caller MUST verify that `expires_at_unix_nanos` and
 * `scope_expires_at_unix_nanos` are still fresh, that `url` is under
 * `scope_physical_url_prefix`, that `scope_operations` permits the required
 * operation, and that `body_offset` plus `body_len` is in bounds for the
 * caller's source buffer. Header values are credentials: callers MUST NOT log
 * them or forward them to any destination outside the validated scope.
 *
 * `scope_credential` states how much the credential in those headers
 * authorizes. `OVSTORAGE_REDIRECT_CREDENTIAL_CONNECTION` and
 * `OVSTORAGE_REDIRECT_CREDENTIAL_UNSPECIFIED` both mean it authorizes more
 * than this one request — other objects, and time beyond
 * `scope_expires_at_unix_nanos` — so a caller that would hand the redirect to
 * a party outside its own process performs the transfer itself instead. Only
 * `OVSTORAGE_REDIRECT_CREDENTIAL_REQUEST` and
 * `OVSTORAGE_REDIRECT_CREDENTIAL_NONE` are safe to delegate, and only while
 * every header on the redirect is one the caller can account for as
 * addressing or conditioning the transfer rather than authorizing it.
 */
typedef struct OvStorage_WriteRedirect {
  const char *method;
  const char *url;
  const ovstorage_header_t *headers;
  size_t headers_len;
  ovstorage_redirect_body_source_kind_t body_source_kind;
  uint64_t body_offset;
  uint64_t body_len;
  const uint8_t *inline_body;
  size_t inline_body_len;
  const char *const *capture_headers;
  size_t capture_headers_len;
  uint32_t capture_body_max_bytes;
  uint64_t expires_at_unix_nanos;
  const char *scope_physical_url_prefix;
  ovstorage_access_ops_t scope_operations;
  uint64_t scope_expires_at_unix_nanos;
  ovstorage_redirect_credential_t scope_credential;
  const char *audit_id;
  uint64_t policy_epoch;
} ovstorage_write_redirect_t;

/**
 * Owned write plan returned by `ovstorage_write_redirect` or a redirecting
 * `ovstorage_continue_write` step. Its fields are read-only borrowed views;
 * release the complete object with `ovstorage_destroy_write_redirect_batch`.
 */
typedef struct OvStorage_WriteRedirectBatch {
  const uint8_t *continuation;
  size_t continuation_len;
  ovstorage_write_redirect_t *redirects;
  size_t redirects_len;
} ovstorage_write_redirect_batch_t;

/**
 * Caller-produced HTTP response for one redirect. All pointers are borrowed
 * and copied by `ovstorage_continue_write` before that function returns.
 */
typedef struct OvStorage_RedirectResult {
  uint16_t status_code;
  const ovstorage_header_t *captured_headers;
  size_t captured_headers_len;
  const uint8_t *captured_body;
  size_t captured_body_len;
} ovstorage_redirect_result_t;

typedef struct OvStorage_RedirectResultBatch {
  const ovstorage_redirect_result_t *results;
  size_t results_len;
} ovstorage_redirect_result_batch_t;

typedef void (*ovstorage_write_redirect_callback_t)(
    ovstorage_status_t status,
    ovstorage_write_redirect_batch_t *redirects,
    const ovstorage_error_t *error,
    void *user_data);

/**
 * Completion for `ovstorage_continue_write`. On success exactly one of `info`
 * or `redirects` is non-NULL and owned by the caller.
 */
typedef void (*ovstorage_write_step_callback_t)(
    ovstorage_status_t status,
    ovstorage_info_t *info,
    ovstorage_write_redirect_batch_t *redirects,
    const ovstorage_error_t *error,
    void *user_data);

/**
 * Pull one input chunk for `ovstorage_write_stream`.
 *
 * On `Chunk`, initialize `out_chunk`; the library consumes it with
 * `ovstorage_destroy_bytes` after copying. On `Error`, optionally overwrite
 * `out_status` and set `*out_error_message` to a borrowed C-string valid for
 * this callback. `End` initializes neither output.
 */
typedef ovstorage_write_stream_step_t (*ovstorage_write_stream_next_t)(
    void *state,
    ovstorage_bytes_t *out_chunk,
    ovstorage_status_t *out_status,
    const char **out_error_message);

typedef void (*ovstorage_write_stream_drop_t)(void *state);

/**
 * Caller-owned pull stream transferred through a writable slot to
 * `ovstorage_write_stream`. Both callbacks must be non-NULL.
 */
typedef struct OvStorage_WriteStream {
  void *state;
  ovstorage_write_stream_next_t next;
  ovstorage_write_stream_drop_t drop;
} ovstorage_write_stream_t;

/**
 * Independently optional presentation fields for
 * `ovstorage_update_connection_attributes`. A false `has_*` flag leaves that
 * field unchanged. `user_metadata` is an optional borrowed set/remove patch
 * built with `ovstorage_create_update_metadata_options`; NULL leaves user
 * metadata unchanged.
 */
typedef struct OvStorage_AttributePatch {
  bool has_display_name;
  const char *display_name;
  bool has_access_mode;
  const char *access_mode;
  bool has_visible;
  bool visible;
  const ovstorage_update_metadata_options_t *user_metadata;
} ovstorage_attribute_patch_t;

typedef void (*ovstorage_status_callback_t)(ovstorage_status_t status,
                                            const ovstorage_error_t *error,
                                            void *user_data);

/**
 * Options for `ovstorage_list`. A NULL `options` or a zeroed struct lists
 * the immediate children with basic metadata.
 *
 * There is no page window: the listing is a stream that carries every
 * entry, and a backend that pages natively follows its own continuation
 * tokens inside the stream. A caller that wants a bounded collection stops
 * consuming (cancel the token) and treats what it has as a prefix of the
 * listing, never as the whole directory.
 */
typedef struct OvStorage_ListOptions {
  bool recursive;
  /**
   * Zero-initialize the options and assign `fields` by name. A positional
   * initializer with `true` in this slot requests only OVSTORAGE_INFO_FIELD_SIZE.
   */
  ovstorage_info_fields_t fields;
  /**
   * Ask for `ovstorage_info_t::versioned_address` on every item even when
   * the listing costs extra work. When false, a backend supplies the pin only
   * when it already has it.
   */
  bool versioned_address;
} ovstorage_list_options_t;

/**
 * Multi-fire callback for `ovstorage_list` and `ovstorage_list_versions`.
 *
 * Entry fire: `entry != NULL`, `error == NULL`, `done == false`. The entry is
 * borrowed and valid only during the callback; `ovstorage_clone_info` retains
 * it. Entries arrive in the order the backend produces them, one fire each,
 * with no continuation token: a backend that pages natively fetches its next
 * page inside the stream. Terminal success: `entry == NULL`, `error == NULL`,
 * `done == true`. Terminal failure: `entry == NULL`, `error != NULL`,
 * `done == true`. Cancelling the token ends the stream between entries with
 * `OVSTORAGE_STATUS_CANCELLED`; the entries already delivered are a prefix of
 * the listing, not the whole of it. Hosts must treat `done == true` as
 * terminal; no fire follows it.
 */
typedef void (*ovstorage_list_entry_callback_t)(const ovstorage_info_t *entry,
                                                const ovstorage_error_t *error,
                                                bool done,
                                                void *user_data);

/**
 * Options for `ovstorage_watch_directory`. A subscription always starts from
 * "now": there is no resume position on this surface. A backend that needs a
 * reconnect token to keep one subscription alive holds it privately and
 * reports a `Lapsed` event when continuity cannot be maintained.
 */
typedef struct OvStorage_WatchDirectoryOptions {
  bool recursive;
  bool include_metadata_changes;
  /**
   * Poll cadence in milliseconds; zero selects the 1000 ms default. A
   * backend without a native change source rescans at this interval. A
   * backend with one (the C file backend on Linux through inotify, and on
   * Windows through ReadDirectoryChangesW) rescans on each notification and
   * keeps a backstop rescan at the larger of this interval and its native
   * backstop (1000 ms by default, set with
   * OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS); a watch that cannot use the native
   * source (remote filesystem or network share, watch limit,
   * OVSTORAGE_C_WATCH_NATIVE=0) polls at this interval instead.
   */
  uint64_t poll_interval_ms;
} ovstorage_watch_directory_options_t;

/**
 * Borrowed view delivered by `ovstorage_watch_directory_callback_t`. Strings
 * remain valid only for the duration of that callback.
 */
typedef struct OvStorage_BackendChangeEvent {
  ovstorage_backend_change_event_kind_t kind;
  const char *address;
  ovstorage_change_kind_t change_kind;
  const char *etag;    /* NULL when absent. */
  const char *version; /* NULL when absent. */
  bool has_size;
  uint64_t size;
  bool has_mtime_unix_nanos;
  uint64_t mtime_unix_nanos;
  uint64_t at_unix_nanos;
  /**
   * On a `Lapsed` event: the instant from which changes may have gone
   * unobserved, when the backend knows it. The host relists to rebuild its
   * state; the backend owns any reconnection.
   */
  bool has_since_unix_nanos;
  uint64_t since_unix_nanos;
} ovstorage_backend_change_event_t;

/**
 * Multi-fire callback for `ovstorage_watch_directory`.
 *
 * Readiness fire: `event->kind == OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OPENED`,
 * `error == NULL`, `done == false`. It is delivered at most once, after the
 * backend watch is established and before any change event; it is omitted
 * when the watch is cancelled or fails before it is established, in which
 * case only the terminal fire is delivered. The opened event has no payload
 * beyond its kind. Hosts must treat `done == true` as terminal regardless of
 * whether `Opened` was seen. Event fire: `event != NULL`,
 * `error == NULL`, `done == false`. The event is borrowed and valid only
 * during the callback. Terminal success:
 * `event == NULL`, `error == NULL`, `done == true`. Terminal failure:
 * `event == NULL`, `error != NULL`, `done == true`.
 *
 * Subscription fires run on the Stack's runtime worker threads, serialized
 * per subscription and in order. A slow callback delays its own subscription;
 * other subscriptions have independent delivery queues. Queue overflow emits
 * `Lapsed` before delivery resumes. Callbacks must return promptly and must
 * not destroy the Stack. A callback may cancel its own token.
 */
typedef void (*ovstorage_watch_directory_callback_t)(
    const ovstorage_backend_change_event_t *event,
    const ovstorage_error_t *error,
    bool done,
    void *user_data);

typedef void (*ovstorage_check_access_callback_t)(ovstorage_status_t status,
                                                  ovstorage_access_decision_t decision,
                                                  const ovstorage_error_t *error,
                                                  void *user_data);

/**
 * Stack build options. `runtime_threads == 0` selects the
 * default: `OVSTORAGE_C_RUNTIME_THREADS` if set, else available parallelism
 * clamped to [2,32]. It sizes the process-global runtime built on the first
 * build and is ignored on later calls (a later build that requests a
 * different non-zero count logs a warning to stderr).
 */
typedef struct OvStorage_StackBuildOptions {
  uint32_t runtime_threads;
} ovstorage_stack_build_options_t;

/**
 * Delivers a built root `LayerHandle` on success from
 * `ovstorage_build_stack`. The caller owns the handle on `Ok` and
 * frees it with `ovstorage_destroy_layer_handle`. On error or cancellation
 * `handle == NULL` and the Stack builder is left intact and reusable.
 */
typedef void (*ovstorage_stack_build_callback_t)(ovstorage_status_t status,
                                                 ovstorage_layer_handle_t *handle,
                                                 const ovstorage_error_t *error,
                                                 void *user_data);

typedef struct OvStorage_ChangeKindSet {
  bool created;
  bool modified;
  bool deleted;
  bool metadata_changed;
} ovstorage_change_kind_set_t;

/**
 * Flat capabilities struct. Caller stack-allocates one and passes a
 * `*mut` to a getter, which overwrites every field.
 */
typedef struct OvStorage_Capabilities {
  bool supports_if_match_write;
  bool supports_no_overwrite_write;
  bool supports_native_metadata_patch;
  bool supports_metadata_rewrite_emulation;
  bool writes_are_atomic;
  bool supports_copy;
  bool supports_rename;
  bool supports_server_side_copy;
  bool supports_server_side_rename;
  bool supports_atomic_rename;
  bool has_real_directories;
  /** Availability: `ovstorage_write` can be attempted. */
  bool supports_write;
  /** Availability: `ovstorage_write_stream` can be attempted. */
  bool supports_write_stream;
  /** Availability: `ovstorage_write_redirect` can be attempted. */
  bool supports_write_redirect;
  /** Availability: `ovstorage_delete` can be attempted. */
  bool supports_delete;
  /** The routed delete operation honors an if-match precondition. */
  bool supports_if_match_delete;
  bool supports_list;
  bool wants_list_backed_stat;
  bool supports_recursive_list;
  bool populates_subdirectory_metadata;
  /** Availability: `ovstorage_create_directory` can be attempted. */
  bool supports_create_directory;
  /** Availability: `ovstorage_delete_directory` can be attempted. */
  bool supports_delete_directory;
  bool supports_version_listing;
  bool has_version_list_order;
  ovstorage_version_list_order_t version_list_order;
  bool populates_effective_permissions_on_stat;
  bool supports_access_check;
  bool supports_watch_directory;
  ovstorage_change_kind_set_t watch_directory_kinds;
  bool has_watch_directory_max_lag;
  uint64_t watch_directory_max_lag_nanos;
  bool has_redirect_size_threshold;
  uint64_t redirect_size_threshold;
} ovstorage_capabilities_t;

/**
 * One NUL-terminated metadata key/value pair.
 *
 * Both pointers are borrowed from the snapshot that carries this entry and
 * remain valid only until that snapshot is destroyed.
 */
typedef struct OvStorage_MetadataEntry {
  const char *key;
  const char *value;
} ovstorage_metadata_entry_t;

/**
 * One `(algorithm, bytes)` checksum a backend reported for an object.
 *
 * `algorithm` is a normalized NUL-terminated token such as `"sha256"` or
 * `"crc32c"`. `bytes` is the raw digest, not a hex or base64 rendering,
 * and is not NUL-terminated. Both are borrowed from the snapshot that
 * carries this entry and remain valid only until that snapshot is
 * destroyed.
 */
typedef struct OvStorage_ChecksumEntry {
  const char *algorithm;
  const uint8_t *bytes;
  size_t bytes_len;
} ovstorage_checksum_entry_t;

/**
 * Immutable object-information snapshot.
 *
 * The library allocates and populates this struct. Every pointer field is
 * borrowed from it: callers read fields directly, do not modify or free them,
 * and destroy only independently owned snapshots with
 * `ovstorage_destroy_info`.
 */
struct OvStorage_Info {
  const char *address;
  ovstorage_object_kind_t kind;
  bool has_size;
  uint64_t size;
  bool has_mtime_unix_nanos;
  uint64_t mtime_unix_nanos;
  const char *etag;    /* NULL when absent. */
  const char *version; /* NULL when absent. */
  const ovstorage_metadata_entry_t *user_metadata;
  size_t user_metadata_len;
  const ovstorage_metadata_entry_t *system_metadata;
  size_t system_metadata_len;
  /**
   * Principal that last modified the object, as the backend names it;
   * NULL when the backend does not report one.
   */
  const char *modified_by;
  /**
   * Checksums the backend reported. `checksums_len == 0` means the
   * backend reported none, which is not a claim that the object has no
   * checksum — only that this answer does not carry one.
   */
  const ovstorage_checksum_entry_t *checksums;
  size_t checksums_len;
  /**
   * The caller's permissions on this object, populated only by backends
   * whose `populates_effective_permissions_on_stat` capability is true.
   * `has_effective_permissions == false` means "not reported", which is
   * distinct from "reported as none permitted".
   */
  bool has_effective_permissions;
  ovstorage_access_ops_t effective_permissions;
  /**
   * Trust declaration for `etag`. `OVSTORAGE_ETAG_STRENGTH_UNSPECIFIED`
   * is untrusted and must be treated as `OVSTORAGE_ETAG_STRENGTH_WEAK`.
   */
  ovstorage_etag_strength_t etag_strength;
  /**
   * The address that names this version of the object, or NULL. A pin,
   * not an identity: reads through it serve this version while the
   * backend retains it, and mutations through it are refused.
   *
   * On a stat or list answer, NULL means the backend does not version
   * the object, or the caller did not ask (`versioned_address` on the
   * stat and list options) and the answer was not free.
   *
   * A write or copy result may carry the pin of the version that
   * operation created. NULL there means only that the result supplies no
   * known pin. It does not establish that the object is unversioned, and
   * a later stat reports the version current at that time, which another
   * writer may have created.
   */
  const char *versioned_address;
};

/**
 * Immutable connection snapshot.
 *
 * All four `auth_state_kind` variants are reachable: the kind is carried
 * through from the plugin unchanged. The `source_*` payload fields are
 * meaningful only when `source_kind` selects their matching variant, and may
 * be populated while inactive. The same holds for the auth-state payloads:
 * `authenticated_*` for `Authenticated`, `awaiting_auth_*` for `AwaitingAuth`,
 * `auth_failed_*` for `AuthFailed`. `Anonymous` carries no payload.
 */
struct OvStorage_Connection {
  const char *id;
  const char *backend_kind;
  const char *display_name; /* Always set. */
  ovstorage_capabilities_t capabilities;
  const char *const *addresses;
  size_t addresses_len;
  const ovstorage_metadata_entry_t *user_metadata;
  size_t user_metadata_len;
  bool has_last_probed;
  uint64_t last_probed_unix_nanos;
  ovstorage_connection_source_kind_t source_kind;
  ovstorage_config_layer_t source_static_layer;
  bool source_runtime_persisted;
  const char *source_broker_principal; /* NULL when absent. */
  ovstorage_connection_auth_state_kind_t auth_state_kind;
  uint32_t auth_failed_attempts;
  const char *auth_failed_message; /* NULL when absent. */
  /**
   * `AuthFailed` payload: the backend's own classification of the failure,
   * mapped onto the coarse status. A permanent rejection reports
   * `OVSTORAGE_STATUS_PERMISSION_DENIED` and a broker outage reports
   * `OVSTORAGE_STATUS_TRANSIENT`, so the two are distinguishable without
   * parsing `auth_failed_message`. `auth_failed_code_name` is the
   * fine-grained plugin error-code name behind that status (for one,
   * `"CredentialExpired"` and `"AuthRequired"` both map to
   * `PermissionDenied`); it is a static string that is never freed.
   * It uses `ovstorage_get_error_code_name`'s vocabulary. The names
   * `"AuthRequired"`, `"AuthExpired"`, and `"AuthCancelled"` are stable C ABI
   * identifiers whose exact spellings will not change.
   */
  ovstorage_status_t auth_failed_code;
  const char *auth_failed_code_name; /* NULL when absent. */
  /** `Authenticated` payload: when the connection last authenticated. */
  bool has_authenticated_at;
  uint64_t authenticated_at_unix_nanos;
  /**
   * `Authenticated` payload: when the current credential expires, when
   * the backend reports one. This is what a caller needs to refresh
   * before an operation fails rather than after.
   */
  bool has_authenticated_expires_at;
  uint64_t authenticated_expires_at_unix_nanos;
  /** `AwaitingAuth` payload: why authentication is pending. */
  ovstorage_auth_reason_t awaiting_auth_reason;
  /**
   * `AwaitingAuth` payload: free-form detail, non-NULL only when
   * `awaiting_auth_reason` is `OVSTORAGE_AUTH_REASON_UNKNOWN`.
   */
  const char *awaiting_auth_unknown_details; /* NULL when absent. */
  /**
   * Instance name of the Layer that owns this connection — the `target`
   * argument `ovstorage_authenticate_connection`,
   * `ovstorage_update_connection_credentials` and
   * `ovstorage_remove_connection` route by, paired with `id`.
   *
   * It is reported on the row so a caller can address the connection
   * without first resolving an owner from an address: a connection parked
   * in `AwaitingAuth` or refused into `AuthFailed` may publish no address
   * at all, and `ovstorage_root_info_t::owning_target` is unreachable for it.
   * NULL when the Layer reports none.
   */
  const char *owning_target; /* NULL when absent. */
  /** Access mode stored by the Layer. NULL means the Layer stores none. */
  const char *access_mode; /* NULL when absent. */
  /** False means the Layer stores no visibility attribute. */
  bool has_visible;
  /** Visibility stored by the Layer, meaningful only when has_visible is true. */
  bool visible;
  /**
   * Normalized credential realm the connection signs in to
   * (`discovery:<root>/`, `nucleus:<server>/`, `oidc:<issuer>/`). NULL when
   * the connection names none (static keys, IAM, anonymous access).
   * `ovstorage_get_access_token` selects by it.
   */
  const char *realm; /* NULL when absent. */
};

/**
 * Immutable connection snapshot. `items` points to `len` contiguous borrowed
 * entries; none may be destroyed independently of the list.
 */
struct OvStorage_ConnectionList {
  const ovstorage_connection_t *items;
  size_t len;
};

/**
 * Connection-watch event. The struct itself is borrowed only for the duration
 * of `ovstorage_connection_change_callback_t`; do not free or retain its pointer.
 * Payload fields not selected by `kind` are NULL.
 */
typedef struct OvStorage_ConnectionChangeEvent {
  /** By-value discriminator selecting the active payload fields. */
  ovstorage_connection_change_kind_t kind;
  /**
   * Snapshot only: the full connection list, OWNED by the callback. It may
   * outlive the callback and must be freed with
   * `ovstorage_destroy_connection_list`.
   */
  ovstorage_connection_list_t *snapshot;
  /**
   * Added/Updated only: the connection row, OWNED by the callback. It may
   * outlive the callback and must be freed with `ovstorage_destroy_connection`.
   */
  ovstorage_connection_t *connection;
  /** Removed only: the id, borrowed for the duration of the callback. */
  const char *removed_id;
  /**
   * Removed only: the owning target retained from the Snapshot/Added/Updated
   * that introduced the row, borrowed for the duration of the callback.
   * NULL when the retained row has no target, no retained row carries the id,
   * or an id-only removal matches multiple retained rows. That last case
   * requests a fresh Snapshot to restore the retained rows, subject to the
   * watch's resync limit. The Router avoids this ambiguity across children by
   * publishing the merged rows at the removal commit; the watch reports each
   * missing colliding (target, id) as Removed
   * with its retained target before delivering that streamed Snapshot.
   */
  const char *removed_owning_target;
} ovstorage_connection_change_event_t;

/**
 * Immutable tagged authentication-event snapshot.
 *
 * Read only the member selected by `kind`. Reading an inactive union member is
 * undefined behaviour. The nested `Succeeded` connection is borrowed from the
 * event and must not be destroyed independently.
 */
struct OvStorage_AuthEvent {
  ovstorage_auth_event_kind_t kind;
  union {
    struct {
      const char *url;
      uint64_t expires_at_unix_nanos;
    } open_browser;
    struct {
      const char *user_code;
      const char *verification_url;
      uint64_t expires_at_unix_nanos;
      uint64_t interval_nanos;
    } device_code;
    struct {
      const char *message;
    } progress;
    struct {
      const ovstorage_connection_t *connection;
      /**
       * The credentials the connection just authenticated with, if the
       * plugin reported any -- not every backend does. Unlike `connection`,
       * this is *not* borrowed: it is owned by this event and freed when
       * `ovstorage_destroy_auth_event` runs, unless
       * `ovstorage_take_succeeded_credentials` has already taken
       * it, which is how a caller pushes it on via
       * `ovstorage_update_connection_credentials` or persists it
       * elsewhere -- both consume ownership, so it cannot stay a borrow.
       * NULL if the plugin reported none, or once taken.
       */
      ovstorage_secret_bundle_t *credentials;
    } succeeded;
    struct {
      ovstorage_status_t code;
      const char *message;
      /**
       * Fine-grained plugin error-code name behind `code`, matching
       * `ovstorage_get_error_code_name`'s vocabulary. The coarse status folds
       * an expired credential, a revoked one and a broker outage that
       * never reached the identity provider onto neighbouring buckets;
       * this names which it was. A static string that is never freed;
       * NULL when the plugin reported no code.
       * The names `"AuthRequired"`, `"AuthExpired"`, and `"AuthCancelled"` are
       * stable C ABI identifiers whose exact spellings will not change.
       */
      const char *code_name;
    } failed;
    /**
     * A connection's access token changed. Carries no token bytes; read the
     * new token with `ovstorage_get_access_token`. `generation` is per connection
     * key and process lifetime: 1 for the first token, plus one for every
     * later rotation or revocation, continuing across a re-add of the same
     * key and from an incumbent to its `ovstorage_replace_connection`
     * successor. `expires_at_unix_nanos` is 0 when the token does not expire
     * and for a revocation.
     */
    struct {
      const char *realm; /* NULL when the connection names none. */
      const char *owning_target;
      const char *connection_id;
      uint64_t expires_at_unix_nanos;
      uint64_t generation;
      ovstorage_token_change_reason_t reason;
    } token_changed;
  } as;
};

/**
 * One service associated with an address root.
 *
 * Every string is NUL-terminated and borrowed from the `RootInfo` that
 * carries the entry. ovstorage stamps `auth_realm`, `auth_owning_target`,
 * `auth_connection_id` and `provider` from the connection that published the
 * root; a provider cannot set them.
 */
typedef struct OvStorage_ServiceEntry {
  /**
   * Transport-defined identifier. For `grpc`, the fully-qualified service
   * name, such as `nvidia.omniverse.live.v1alpha.LiveService`; compare it
   * with the version segment dropped.
   */
  const char *kind;
  /** URL or authority of the service. */
  const char *endpoint;
  /** `grpc`, `http`, `nucleus`, or another transport a consumer may ignore. */
  const char *transport;
  ovstorage_transport_security_t tls;
  /** The sign-in the service accepts: a realm name, or `"none"`. */
  const char *auth_realm;
  /**
   * Instance name of the Layer owning the connection that serves
   * `auth_realm`. NULL for `"none"`.
   */
  const char *auth_owning_target; /* NULL when absent. */
  /** The connection that serves `auth_realm`. NULL for `"none"`. */
  const char *auth_connection_id; /* NULL when absent. */
  ovstorage_service_source_t source;
  /** The Layer that answered, for diagnostics. */
  const char *provider;
  const ovstorage_metadata_entry_t *metadata;
  size_t metadata_len;
} ovstorage_service_entry_t;

/**
 * Immutable address-root snapshot.
 *
 * The `source_*` payload fields are meaningful only when `source_kind`
 * selects their matching variant, and may be populated while inactive.
 * Alias-source payloads are meaningful only for `Alias`, then only when
 * `source_alias_source_kind` selects their matching variant. Alias-state
 * fields are gated by `has_alias_state`; the reason is meaningful only for
 * `ChainTooLong`.
 */
struct OvStorage_RootInfo {
  const char *root;
  const char *layer_kind;
  const char *display_name; /* NULL when absent. */
  bool has_connection_id;
  const char *connection_id; /* NULL when absent. */
  bool visible;
  ovstorage_address_visibility_t visibility;
  ovstorage_capabilities_t capabilities;
  ovstorage_route_source_kind_t source_kind;
  ovstorage_config_layer_t source_static_layer;
  const char *source_connection_id; /* NULL when absent. */
  const char *source_broker_principal; /* NULL when absent. */
  const char *source_alias_to; /* NULL when absent. */
  ovstorage_alias_source_kind_t source_alias_source_kind;
  ovstorage_config_layer_t source_alias_source_static_layer;
  bool source_alias_source_runtime_persisted;
  const char *source_alias_source_broker_principal; /* NULL when absent. */
  bool has_alias_state;
  ovstorage_alias_state_kind_t alias_state_kind;
  const char *alias_state_chain_too_long_reason; /* NULL when absent. */
  const ovstorage_metadata_entry_t *user_metadata;
  size_t user_metadata_len;
  bool has_icon;
  const uint8_t *icon;
  size_t icon_len;
  /**
   * Instance name of the Layer that owns connections for this root — the
   * `target` argument `ovstorage_authenticate_connection`,
   * `ovstorage_update_connection_credentials` and
   * `ovstorage_remove_connection` route by.
   *
   * It is reported here because it is not derivable from `root`: a
   * composite plugin's internal owning backend has a different name from
   * the outer root, and the resolution that knows the difference is
   * host-side. NULL when the Layer reports none, in which case there is
   * no connection op to address.
   */
  const char *owning_target; /* NULL when absent. */
  /**
   * What a range read against this root actually costs. A caller
   * deciding between `ovstorage_read_bytes` with a window and
   * `ovstorage_read_local_file` needs this: `MaterializeOnly` means a
   * one-kilobyte window pulls the whole object.
   */
  ovstorage_range_read_strategy_t range_read_strategy;
  /**
   * Services associated with this root (the Live Edit service, and whatever
   * else discovery lists): `services_len` entries borrowed from this
   * `RootInfo`. Consumers filter by `transport` and `kind`. NULL when
   * `services_len` is 0.
   */
  const ovstorage_service_entry_t *services;
  size_t services_len;
  /**
   * When the provider last obtained `services`, in nanoseconds since the
   * Unix epoch; 0 when it never did.
   */
  uint64_t services_refreshed_at_unix_nanos;
  /**
   * True when a whole-object read of this root serves the object's own
   * bytes in place: the `LocalDelegate` a read hands back names the source
   * file itself, so nothing is staged, materialized or leased, and a cache
   * in front of the route has nothing to hold. It is reported by the
   * producer of the content and never inferred from which result variant a
   * read returns; a brokered or remote route is always false. A caller that
   * would otherwise copy the object somewhere local can take the delegate's
   * path straight from `ovstorage_read` instead.
   *
   * Code that builds against more than one drop probes it with
   * `OVSTORAGE_HAS_ROOT_INFO_READS_IN_PLACE`.
   */
  bool reads_in_place;
  /**
   * True when addresses match this root with ASCII case folding, as its
   * provider reports it: the answer the Rust and Python surfaces give for
   * the same root.
   *
   * It is the last field of this struct, so code that builds against more
   * than one drop probes it with
   * `OVSTORAGE_HAS_ROOT_INFO_CASE_INSENSITIVE`.
   */
  bool case_insensitive;
};

/** Address-root counterpart of `ovstorage_connection_list_t`. */
struct OvStorage_RootInfoList {
  const ovstorage_root_info_t *items;
  size_t len;
};

/**
 * Delivers a single owned `Connection` on success. The caller owns the
 * handle on `Ok` and frees it with `ovstorage_destroy_connection`.
 */
typedef void (*ovstorage_connection_callback_t)(ovstorage_status_t status,
                                                ovstorage_connection_t *connection,
                                                const ovstorage_error_t *error,
                                                void *user_data);

/**
 * Delivers an owned `ConnectionList` snapshot on success. The caller
 * owns the handle on `Ok` and frees it with
 * `ovstorage_destroy_connection_list`.
 */
typedef void (*ovstorage_connection_list_callback_t)(ovstorage_status_t status,
                                                     ovstorage_connection_list_t *list,
                                                     const ovstorage_error_t *error,
                                                     void *user_data);

/**
 * Multi-fire callback for `ovstorage_watch_connections`.
 *
 * Event fire: `event != NULL`, `error == NULL`, `done == false`. The event
 * frame is borrowed; ownership of its Snapshot or Added/Updated payload is
 * transferred as documented on `ovstorage_connection_change_event_t`.
 * Terminal fire: `event == NULL`, `done == true`, exactly once. A NULL error
 * means Ended (successful termination); otherwise the error describes the
 * reason, including `OVSTORAGE_STATUS_CANCELLED` for explicit cancellation.
 * The error is borrowed for the callback and must not be freed or retained.
 */
typedef void (*ovstorage_connection_change_callback_t)(
    const ovstorage_connection_change_event_t *event,
    const ovstorage_error_t *error,
    bool done,
    void *user_data);

/**
 * Multi-fire callback for `ovstorage_authenticate_connection`.
 *
 * Per-event fire: `event != NULL`, `error == NULL`, `done == false`;
 * the caller owns `event` and must free it with
 * `ovstorage_destroy_auth_event`.
 * Final fire: `event == NULL`, `done == true`. If the stream ends normally
 * and its last event was `Failed`, `error` carries that event's code,
 * code_name and message; if its last event was `Cancelled`, it carries
 * `OVSTORAGE_STATUS_CANCELLED`.
 * Stream errors, cancellation and event-conversion failures also produce a
 * non-NULL error and take precedence over the last event. The host frees
 * the error message after the callback returns.
 * A null final error alone does not confirm sign-in: empty streams and
 * streams ending with `Progress`, `DeviceCode` or `OpenBrowser` also
 * complete without an error, even if an earlier event was `Failed`.
 * Confirm sign-in from a last event of `Succeeded` and a null final error.
 */
typedef void (*ovstorage_auth_event_callback_t)(ovstorage_auth_event_t *event,
                                                const ovstorage_error_t *error,
                                                bool done,
                                                void *user_data);

/**
 * Delivers an owned `RootInfoList` snapshot on success. The caller owns
 * the handle on `Ok` and frees it with `ovstorage_destroy_root_info_list`.
 */
typedef void (*ovstorage_root_info_list_callback_t)(ovstorage_status_t status,
                                                    ovstorage_root_info_list_t *list,
                                                    const ovstorage_error_t *error,
                                                    void *user_data);

/**
 * Delivers one owned `RootInfo` on success. The caller owns `root` and must
 * destroy it with `ovstorage_destroy_root_info`. On error, `root` is NULL and
 * `error` describes the failure.
 */
typedef void (*ovstorage_root_info_callback_t)(ovstorage_status_t status,
                                               ovstorage_root_info_t *root,
                                               const ovstorage_error_t *error,
                                               void *user_data);

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * Free the heap `message` carried by `error` (if any) and reset the
 * struct to the `Ok`/empty state, ready to receive a later call's error.
 *
 * # Safety
 *
 * `error` must be NULL (a no-op) or point to a valid `ovstorage_error_t`
 * that is either zero-initialized or was last written by this library;
 * its `message` is freed here, so a stale or caller-fabricated pointer
 * is undefined behavior. Pointers previously returned by
 * `ovstorage_get_error_message` dangle afterwards. No other thread may
 * access `*error` during the call.
 */
void ovstorage_clear_error(ovstorage_error_t *error);

/**
 * Borrowed failure message carried by `error`, or NULL when `error` is
 * NULL or carries none. Owned by `error`: valid until
 * `ovstorage_clear_error` runs on it or a later call overwrites it;
 * do not free.
 *
 * # Safety
 *
 * `error` must be NULL or a valid `ovstorage_error_t*`.
 */
const char *ovstorage_get_error_message(const ovstorage_error_t *error);

/**
 * Machine-readable name carried by `error`. Plugin-originated errors retain
 * the finer plugin name (e.g. `"BrokerUnavailable"` behind
 * `OVSTORAGE_STATUS_TRANSIENT`); errors minted by the C host carry the coarse
 * status name. The name does not identify the error's origin or establish
 * object absence without operation context. The plugin code names
 * `"AuthRequired"`, `"AuthExpired"`, and `"AuthCancelled"` are stable C ABI
 * identifiers: their exact spellings will not change, so callers may use them
 * to distinguish authentication failures folded into a coarse status. The same
 * guarantee applies to `ovstorage_connection_t::auth_failed_code_name` and
 * `ovstorage_auth_event_t::as.failed.code_name`. Returns NULL when `error` is NULL
 * or carries no code name. The returned pointer is a
 * static string owned by the library: it stays valid for the process lifetime,
 * must not be freed, and outlives `ovstorage_clear_error` on `error`.
 *
 * # Safety
 *
 * `error` must be NULL or a valid `ovstorage_error_t*`.
 */
const char *ovstorage_get_error_code_name(const ovstorage_error_t *error);

/**
 * Whether a blind retry of the operation that produced `status` might
 * succeed. Exactly `OVSTORAGE_STATUS_TRANSIENT` and `OVSTORAGE_STATUS_RESOURCE_EXHAUSTED`
 * are retryable; every other value — including
 * `OVSTORAGE_STATUS_READ_CAP_EXCEEDED` and status values appended by
 * a newer library — reports `false`, matching the unknown-status
 * Internal-equivalent rule documented on `ovstorage_status_t`.
 *
 * # Safety
 *
 * `status` must be an `ovstorage_status_t` value produced by this library
 * (any declared discriminant; arbitrary integers are not valid input).
 */
bool ovstorage_is_status_retryable(ovstorage_status_t status);

/**
 * Release string of the copy that answers, e.g. `"0.4.0"`.
 *
 * Returns the `MAJOR.MINOR.PATCH` spelling of the `OVSTORAGE_VERSION_*`
 * macros this copy was compiled with. The pointer is a static string owned
 * by the library: it is valid until the answering library image is unloaded,
 * so a caller that keeps the string longer must copy it. It must not be
 * freed. When several separately compiled copies share a process, each
 * answers for its own image, so a consumer can read another component's
 * copy at run time and compare it against its own `OVSTORAGE_VERSION_*`.
 *
 * # Safety
 *
 * None; callable at any time, allocation-free, and thread-safe.
 */
const char *ovstorage_get_version(void);

/**
 * Plugin ABI version this copy's loader and `ovstorage_import_handle`
 * accept, i.e. the `OVSTORAGE_PLUGIN_ABI_VERSION` from `ovstorage_plugin.h`
 * that this image was built against. A handle or plugin advertising any
 * other Layer ABI is refused (`ovstorage_import_handle` returns
 * `OVSTORAGE_STATUS_INCOMPATIBLE_TYPE`). When several copies share a
 * process, each answers for its own image, so a producer and a consumer can
 * confirm they agree before exchanging an `OvStoragePlugin_LayerHandle`.
 *
 * # Safety
 *
 * None; callable at any time, allocation-free, and thread-safe.
 */
uint32_t ovstorage_get_plugin_abi_version(void);

/**
 * Whether the calling thread is one of this copy's runtime or callback
 * threads: a thread on which blocking until an ovstorage operation completes
 * can deadlock, because delivering that completion may need this very
 * thread. A host that wraps the asynchronous API in a blocking call asks this
 * first and fails the call instead of waiting when it returns true.
 *
 * Returns true:
 * - on every worker of the process-global runtime pool, which runs the
 *   built-in file backend, dispatches every operation to its Layer, and
 *   delivers the file backend's completions;
 * - on the dedicated threads that pull plugin streams (`read_stream`,
 *   `list`, `watch_directory` and authentication events), on the built-in
 *   file backend's directory-watch threads, and on the threads that run an
 *   `ovstorage_build_stack`;
 * - on any other thread, for as long as a plugin's call into this copy is in
 *   progress on it: a completion (and with it the operation callback it
 *   delivers), a pushed directory-watch event or terminal, a pull of an
 *   `ovstorage_write_stream_t` source, and a host callback such as a plugin log
 *   record reaching the log sink.
 *
 * So every operation callback observes true, whichever thread a plugin fires
 * it on. The exception is a callback that a call invokes inline on the
 * calling thread, before it returns, to report a request it refused to start;
 * that callback observes the caller's own answer.
 *
 * Returns false on every other thread. A thread that gets false is not one
 * this copy needs to deliver any completion, so blocking it cannot by itself
 * keep a completion of any Stack built by this copy from arriving. The answer
 * is the same for every Stack, because the runtime pool and the loaded
 * plugins are shared by all of them. When several separately compiled copies
 * share a process, each answers for its own threads and callbacks only.
 *
 * The answer is a thread-local read, cheap enough to call before every
 * blocking wait.
 *
 * # Safety
 *
 * None; callable at any time from any thread, allocation-free, and
 * thread-safe.
 */
bool ovstorage_is_runtime_thread(void);

/**
 * Explicitly initialize the process-global auth substrate.
 *
 * The plugin SPI's host callbacks are set-once-per-process (see the
 * loader comment in `ovstorage::loader::register_host_substrate`), so
 * the `(SecretStore, AuthRefreshLock)` pair is shared across every Stack
 * and plugin load in one process. This function lets callers pin a
 * chosen `auth_dir` and credential namespace before any plugin is loaded.
 *
 * `options = NULL` uses the default `auth_dir` (resolved from
 * `$OVSTORAGE_AUTH_DIR`, else the platform per-user data directory plus
 * `ovstorage/auth`, else a user-scoped temporary fallback) and the `default`
 * credential namespace. Calling this twice with the same resolved path and
 * namespace is a no-op; calling it with a different path or namespace returns
 * `OVSTORAGE_STATUS_UNSUPPORTED`. `ovstorage_load_plugin` auto-initializes the
 * substrate with the default `auth_dir` and namespace if this was not called
 * first.
 *
 * Pinning is one-shot and process-global, so a non-NULL `options` must
 * set `auth_dir` and/or `credential_namespace`: setting both fields to NULL
 * returns `OVSTORAGE_STATUS_INVALID_ARGUMENT` rather than quietly pinning the
 * defaults and making a later explicit call fail with
 * `OVSTORAGE_STATUS_UNSUPPORTED`. Pass `options = NULL` to ask for both
 * defaults.
 *
 * # Safety
 *
 * `options` must be NULL or point to a valid
 * `ovstorage_init_auth_substrate_options_t` whose non-NULL fields are
 * NUL-terminated strings that stay valid for the duration of the call (they
 * are copied, not retained). `auth_dir` must be non-empty valid UTF-8 and
 * `credential_namespace` must have the form documented on the struct.
 * `out_error` must be NULL or a valid `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_initialize_auth_substrate(const ovstorage_init_auth_substrate_options_t *options,
                                                       ovstorage_error_t *out_error);

/**
 * `ovstorage_initialize_auth_substrate` that also mints this copy's credential
 * authority, the one documented read path for the access tokens a stack's
 * connections hold.
 *
 * The authority is minted at most once per ovstorage copy, by the first
 * call that finds no substrate yet and creates it: that call returns
 * `OVSTORAGE_STATUS_OK` and writes the handle to `*out_authority`. Every
 * later call, and any call after the substrate already exists — from
 * `ovstorage_initialize_auth_substrate`, from `ovstorage_load_plugin`'s
 * auto-initialization, or from an earlier call to this function — returns
 * `OVSTORAGE_STATUS_ALREADY_INITIALIZED`, writes NULL and changes nothing. The
 * idempotent no-op path of `ovstorage_initialize_auth_substrate` never mints one.
 * Register the substrate through this function before the first
 * `ovstorage_load_plugin` to hold the authority.
 *
 * Options and their errors are those of `ovstorage_initialize_auth_substrate`.
 * The handle is owned by the library for the process lifetime and is never
 * freed. The language bindings expose none of this.
 *
 * # Safety
 *
 * As `ovstorage_initialize_auth_substrate`. `out_authority` must be a valid
 * `ovstorage_credential_authority_t**`.
 */
ovstorage_status_t ovstorage_initialize_auth_substrate_with_authority(const ovstorage_init_auth_substrate_options_t *options,
                                                                      ovstorage_credential_authority_t **out_authority,
                                                                      ovstorage_error_t *out_error);

/**
 * Configure the process-wide route for logs emitted by loaded plugins.
 *
 * The production default is `Warn`: TRACE, DEBUG, and INFO records are
 * discarded before formatting or writing, while WARN and ERROR records go to
 * stderr. Passing non-NULL `options` selects a threshold and, optionally, a
 * host-owned sink. Passing NULL removes an explicit selection and re-enables
 * the environment fallback: `$OVSTORAGE_LOG`, then `$RUST_LOG`, then `Warn`.
 * It reads that fallback on the first plugin log and whenever options are
 * reset, retaining the resulting threshold until the next reset.
 * The fallback reduces valid comma-separated global and target-level Rust
 * directives to their most verbose declared level and does not provide
 * target-specific routing; a bare valid target selects Trace, and `off`
 * disables plugin records. Numeric Rust levels `0` through `5` are accepted
 * too. A malformed directive invalidates its whole variable, so an invalid
 * `OVSTORAGE_LOG` falls through to `RUST_LOG`, then Warn, matching the Rust
 * host. Embedders that need target-specific control use a sink. An explicit
 * configuration always takes precedence over the environment.
 *
 * `options->level` must be a declared `ovstorage_plugin_log_level_t` value.
 * This setter serializes with plugin callbacks. It is intended for process
 * initialization; a sink must not call this function or another ovstorage API.
 *
 * # Safety
 *
 * `options` must be NULL or point to a valid options struct for the duration
 * of the call. The sink and `sink_state` are borrowed until replaced or reset.
 * `out_error` must be NULL or valid writable `ovstorage_error_t*` storage.
 */
ovstorage_status_t ovstorage_set_plugin_log_options(const ovstorage_plugin_log_options_t *options,
                                                    ovstorage_error_t *out_error);

/**
 * Install a plugin-metrics sink with non-NULL `options`, or remove it with
 * NULL. The setting applies only to this runtime copy. In a two-copy
 * topology, configure the producer copy that loads the plugins.
 *
 * `add`, `observe`, and `set` may run concurrently on plugin threads,
 * runtime workers, or the caller's thread. These calls are NOT serialized,
 * unlike the log sink. The sink must be thread-safe, must not block, and
 * must not call any ovstorage API. Registration calls, including this
 * setter's replay, are serialized with each other. Every pointer argument
 * passed to a callback is valid only for that call.
 *
 * The setter replays every instrument registered so far to the new sink in
 * registration order before returning. It returns only after no call into
 * the previous sink is still running, so the previous `sink_state` may be
 * freed afterwards. Calling this setter from inside a sink callback returns
 * `OVSTORAGE_STATUS_INVALID_ARGUMENT` and changes nothing; re-entrancy is
 * detected per thread rather than deadlocking.
 *
 * With no sink (the default, or after passing NULL), plugins still see a
 * non-NULL metrics trampoline table. Registration still succeeds into the
 * runtime registry, and `add`, `observe`, and `set` return after one atomic
 * load, dropping measurements with the same behavior as a NULL plugin-side
 * sink.
 *
 * `options->sink` being NULL or `sink->struct_size` being smaller than
 * `sizeof(size_t)` returns `OVSTORAGE_STATUS_INVALID_ARGUMENT`. Allocation
 * failure returns `OVSTORAGE_STATUS_RESOURCE_EXHAUSTED`.
 *
 * # Safety
 *
 * `options` must be NULL or point to a valid options struct for the call.
 * The sink table must be valid for its first `struct_size` bytes, which are
 * copied during the call; `sink_state` is borrowed until replaced or reset.
 * `out_error` must be NULL or valid writable `ovstorage_error_t*` storage.
 */
ovstorage_status_t ovstorage_set_plugin_metrics_options(const ovstorage_plugin_metrics_options_t *options,
                                                        ovstorage_error_t *out_error);

/**
 * Create a cancel token to hand to the async ops that accept one.
 *
 * # Safety
 *
 * No preconditions. The returned token is owned by the caller and must
 * be freed exactly once with `ovstorage_destroy_cancel_token`.
 */
ovstorage_cancel_token_t *ovstorage_create_cancel_token(void);

/**
 * # Safety
 *
 * `token` must be NULL (a no-op) or a pointer from
 * `ovstorage_create_cancel_token` not yet destroyed; it is freed here
 * and must not be used afterwards. Each async op clones the underlying
 * token during the call that receives it, so in-flight operations do
 * not need `token` to stay alive — but no thread may still be inside a
 * call that was passed `token` when it is destroyed.
 */
void ovstorage_destroy_cancel_token(ovstorage_cancel_token_t *token);

/**
 * Request cancellation: every pending and future operation handed this
 * token completes with `OVSTORAGE_STATUS_CANCELLED`.
 *
 * # Safety
 *
 * `token` must be NULL (a no-op) or a live pointer from
 * `ovstorage_create_cancel_token`. Callable from any thread,
 * concurrently with the operations observing the token.
 */
void ovstorage_request_cancellation(const ovstorage_cancel_token_t *token);

/**
 * Whether `ovstorage_request_cancellation` has run on `token`;
 * `false` when `token` is NULL.
 *
 * # Safety
 *
 * `token` must be NULL or a live pointer from
 * `ovstorage_create_cancel_token`. Callable from any thread.
 */
bool ovstorage_is_cancellation_requested(const ovstorage_cancel_token_t *token);

/**
 * Create an empty set/remove metadata edit list for
 * `ovstorage_update_metadata`.
 *
 * # Safety
 *
 * No preconditions. The returned handle is owned by the caller and must
 * be freed exactly once with
 * `ovstorage_destroy_update_metadata_options`.
 * `ovstorage_update_metadata` borrows it (the edits are copied during
 * the call), so the caller still frees it afterwards.
 */
ovstorage_update_metadata_options_t *ovstorage_create_update_metadata_options(void);

/**
 * # Safety
 *
 * `options` must be NULL (a no-op) or a pointer from
 * `ovstorage_create_update_metadata_options` not yet destroyed; it is
 * freed here and must not be used afterwards.
 */
void ovstorage_destroy_update_metadata_options(ovstorage_update_metadata_options_t *options);

/**
 * Record a `key = value` metadata upsert in `options`.
 *
 * # Safety
 *
 * `options` must be a live pointer from
 * `ovstorage_create_update_metadata_options` with no concurrent
 * access. `key` and `value` must be NUL-terminated UTF-8 strings valid
 * for the duration of the call (they are copied). `out_error` must be
 * NULL or a valid `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_set_metadata_option(ovstorage_update_metadata_options_t *options,
                                                 const char *key,
                                                 const char *value,
                                                 ovstorage_error_t *out_error);

/**
 * Record the removal of metadata key `key` in `options`.
 *
 * # Safety
 *
 * `options` must be a live pointer from
 * `ovstorage_create_update_metadata_options` with no concurrent
 * access. `key` must be a NUL-terminated UTF-8 string valid for the
 * duration of the call (it is copied). `out_error` must be NULL or a
 * valid `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_remove_metadata_option(ovstorage_update_metadata_options_t *options,
                                                    const char *key,
                                                    ovstorage_error_t *out_error);

/**
 * Free the heap `reason` carried by `decision` (if any) and reset the
 * field to NULL.
 *
 * # Safety
 *
 * `decision` must be NULL (a no-op) or point to a valid
 * `ovstorage_access_decision_t` whose `reason` is NULL or the exact
 * pointer a check-access callback delivered, not yet freed. No other
 * thread may access `*decision` during the call.
 */
void ovstorage_clear_access_decision(ovstorage_access_decision_t *decision);

/**
 * Release the buffer behind a `Bytes` value delivered by a read
 * callback and reset it to empty; a second call on the reset value is
 * a no-op. For a mapped `Bytes` (see `ovstorage_read_bytes`) this unmaps
 * the file and then releases the cache's pin on it.
 *
 * # Safety
 *
 * `bytes` must be NULL (a no-op) or point to a `Bytes` value produced
 * by this library with its `data`/`len`/`free_ctx` fields unmodified.
 * `data` dangles after the call. No other thread may access `*bytes`
 * during the call.
 */
void ovstorage_destroy_bytes(ovstorage_bytes_t *bytes);

/**
 * Destroy an owned redirect batch returned by a write callback.
 *
 * # Safety
 *
 * `batch` must be NULL (a no-op) or an unmodified batch returned by this
 * library and not yet destroyed. Every borrowed pointer within it dangles
 * afterwards.
 */
void ovstorage_destroy_write_redirect_batch(ovstorage_write_redirect_batch_t *batch);

/**
 * # Safety
 *
 * `info` must be NULL (a no-op) or an independently owned
 * `ovstorage_info_t*` delivered through a callback or returned by
 * `ovstorage_clone_info`, not yet destroyed. Do not pass a borrowed list
 * entry or the borrowed pointer returned by `ovstorage_get_local_delegate_info`.
 */
void ovstorage_destroy_info(ovstorage_info_t *info);

/**
 * Deep-copy one object-information snapshot.
 *
 * # Safety
 *
 * `info` must be NULL or point to a valid snapshot. Returns NULL for a
 * NULL input or allocation failure; otherwise the caller owns the result
 * and destroys it with `ovstorage_destroy_info`.
 */
ovstorage_info_t *ovstorage_clone_info(const ovstorage_info_t *info);

/**
 * # Safety
 *
 * `delegate` must be NULL (a no-op) or an owned
 * `ovstorage_local_delegate_t*` delivered by a read-local-file callback,
 * not yet destroyed; it is freed here. The borrowed pointers returned
 * by `ovstorage_get_local_delegate_path` and
 * `ovstorage_get_local_delegate_info` dangle afterwards. If the producing
 * backend supplied a lease for the local path, destroying the delegate
 * releases that lease exactly once, and the pinned guarantee (see
 * `ovstorage_local_delegate_t`) ends with it: unmap the file before this call.
 */
void ovstorage_destroy_local_delegate(ovstorage_local_delegate_t *delegate);

/**
 * Borrowed local filesystem path of the delegated object; NULL if
 * `delegate` is NULL. Owned by `delegate`: valid until it is destroyed;
 * do not free. When the producer supplied a path lease, the delegate keeps
 * that lease alive until destruction, and the file at this path is pinned:
 * it may be opened and memory-mapped read-only until then. Without a lease
 * the path names the live source file, which other writers may replace or
 * modify (see `ovstorage_local_delegate_t`).
 *
 * # Safety
 *
 * `delegate` must be NULL or a valid `ovstorage_local_delegate_t*`.
 */
const char *ovstorage_get_local_delegate_path(const ovstorage_local_delegate_t *delegate);

/**
 * Whether the producer attached a lease to `delegate`, making it pinned:
 * true means ovstorage leaves the file at `ovstorage_get_local_delegate_path`
 * unchanged, and keeps its bytes matching `ovstorage_get_local_delegate_info`,
 * until the delegate is destroyed, except in the one case
 * `ovstorage_local_delegate_t` documents: a hub-cache lease a reconnect dropped
 * and that could not be re-acquired still reports true. False for a
 * delegate means its path names the live source file. A NULL `delegate`
 * also reports false, and has no path at all. See `ovstorage_local_delegate_t`
 * for both guarantees.
 *
 * # Safety
 *
 * `delegate` must be NULL or a valid `ovstorage_local_delegate_t*`.
 */
bool ovstorage_is_local_delegate_pinned(const ovstorage_local_delegate_t *delegate);

/**
 * Borrowed `ovstorage_info_t*` snapshot delivered with the delegated path;
 * NULL if `delegate` is NULL. Owned by `delegate`: valid until it is
 * destroyed and must NOT be passed to `ovstorage_destroy_info`. Available
 * fields are backend-dependent and may differ from a later `stat` result.
 *
 * # Safety
 *
 * `delegate` must be NULL or a valid `ovstorage_local_delegate_t*`.
 */
const ovstorage_info_t *ovstorage_get_local_delegate_info(const ovstorage_local_delegate_t *delegate);

/**
 * # Safety
 *
 * `value` must be a NUL-terminated UTF-8 C-string valid for the duration
 * of the call (it is copied), or NULL. Returns an owned `*mut ConfigValue`
 * the caller frees exactly once with `ovstorage_destroy_config_value`,
 * or NULL if `value` is NULL or contains non-UTF-8 bytes.
 */
ovstorage_config_value_t *ovstorage_create_config_value_from_string(const char *value);

/**
 * # Safety
 *
 * No preconditions. Returns an owned `*mut ConfigValue` the caller frees
 * exactly once with `ovstorage_destroy_config_value`.
 */
ovstorage_config_value_t *ovstorage_create_config_value_from_int(int64_t value);

/**
 * # Safety
 *
 * No preconditions. Returns an owned `*mut ConfigValue` the caller frees
 * exactly once with `ovstorage_destroy_config_value`.
 */
ovstorage_config_value_t *ovstorage_create_config_value_from_bool(bool value);

/**
 * Build a Toml-variant `ConfigValue` from a TOML-formatted string.
 * Carries nested tables / arrays of tables across the ABI.
 *
 * # Safety
 *
 * `toml` must be a NUL-terminated UTF-8 C-string valid for the duration
 * of the call (it is copied), or NULL. Returns an owned `*mut ConfigValue`
 * the caller frees exactly once with `ovstorage_destroy_config_value`,
 * or NULL if `toml` is NULL or contains non-UTF-8 bytes.
 */
ovstorage_config_value_t *ovstorage_create_config_value_from_toml(const char *toml);

/**
 * # Safety
 *
 * `value` must be NULL (a no-op) or a pointer from a create function
 * not yet destroyed. It is freed here and must not be used afterwards.
 */
void ovstorage_destroy_config_value(ovstorage_config_value_t *value);

/**
 * # Safety
 *
 * `value` must be NULL or a valid `*const ConfigValue`. Returns
 * `ConfigValueKind::String` if `value` is NULL or the handle was already
 * consumed; otherwise returns the stored variant.
 */
ovstorage_config_value_kind_t ovstorage_get_config_value_kind(const ovstorage_config_value_t *value);

/**
 * Returns a borrowed `*const c_char` that is valid until the handle
 * is destroyed. Returns null if the variant is not String or the
 * handle is null.
 *
 * # Safety
 *
 * `value` must be NULL or a valid `*const ConfigValue`.
 */
const char *ovstorage_get_config_value_as_string(const ovstorage_config_value_t *value);

/**
 * Returns the inner i64. Returns 0 if the variant is not Int or the
 * handle is null.
 *
 * # Safety
 *
 * `value` must be NULL or a valid `*const ConfigValue`.
 */
int64_t ovstorage_get_config_value_as_int(const ovstorage_config_value_t *value);

/**
 * Returns the inner bool. Returns false if the variant is not Bool
 * or the handle is null.
 *
 * # Safety
 *
 * `value` must be NULL or a valid `*const ConfigValue`.
 */
bool ovstorage_get_config_value_as_bool(const ovstorage_config_value_t *value);

/**
 * Returns a borrowed `*const c_char` pointing at the reserialized TOML
 * payload, valid until the handle is destroyed. Returns null if the
 * variant is not Toml or the handle is null.
 *
 * # Safety
 *
 * `value` must be NULL or a valid `*const ConfigValue`.
 */
const char *ovstorage_get_config_value_as_toml(const ovstorage_config_value_t *value);

/**
 * # Safety
 *
 * `data` must either be NULL (equivalent to zero-length input) or point
 * to readable bytes for the range [0, len). If `data` is non-NULL, the
 * caller may free it immediately upon return (the bytes are copied).
 * Returns an owned `*mut SecretValue` the caller frees exactly once with
 * `ovstorage_destroy_secret_value`.
 */
ovstorage_secret_value_t *ovstorage_create_secret_value_from_bytes(const uint8_t *data, size_t len);

/**
 * # Safety
 *
 * `data` must either be NULL (equivalent to zero-length input) or point
 * to readable bytes for the range [0, len). If `data` is non-NULL, the
 * caller may free it immediately upon return (the bytes are copied).
 * Returns an owned `*mut SecretValue` the caller frees exactly once with
 * `ovstorage_destroy_secret_value`.
 */
ovstorage_secret_value_t *ovstorage_create_secret_value_from_file(const uint8_t *data, size_t len);

/**
 * # Safety
 *
 * `token` must either be NULL or point to readable bytes for the range
 * [0, token_len); `refresh` must either be NULL or point to readable
 * bytes for [0, refresh_len). Both are copied; the caller may free them
 * immediately upon return. `has_refresh` and `has_expires_at` control
 * which of the optional fields are populated; the corresponding values
 * are interpreted only when these flags are true. Returns an owned
 * `*mut SecretValue` the caller frees exactly once with
 * `ovstorage_destroy_secret_value`.
 */
ovstorage_secret_value_t *ovstorage_create_secret_value_from_oauth_token(const uint8_t *token,
                                                                         size_t token_len,
                                                                         const uint8_t *refresh,
                                                                         size_t refresh_len,
                                                                         bool has_refresh,
                                                                         uint64_t expires_at_unix_nanos,
                                                                         bool has_expires_at);

/**
 * # Safety
 *
 * `cert_pem` must either be NULL or point to readable bytes for the range
 * [0, cert_len); `key_pem` must either be NULL or point to readable bytes
 * for [0, key_len). Both are copied; the caller may free them immediately
 * upon return. Returns an owned `*mut SecretValue` the caller frees
 * exactly once with `ovstorage_destroy_secret_value`.
 */
ovstorage_secret_value_t *ovstorage_create_secret_value_from_mtls_cert_pair(const uint8_t *cert_pem,
                                                                            size_t cert_len,
                                                                            const uint8_t *key_pem,
                                                                            size_t key_len);

/**
 * # Safety
 *
 * No preconditions. Returns an owned `*mut SecretValue` the caller frees
 * exactly once with `ovstorage_destroy_secret_value`.
 */
ovstorage_secret_value_t *ovstorage_create_secret_value_for_system_identity(void);

/**
 * # Safety
 *
 * `value` must be NULL (a no-op) or a pointer from a create function
 * not yet destroyed. It is freed here and must not be used afterwards.
 */
void ovstorage_destroy_secret_value(ovstorage_secret_value_t *value);

/**
 * # Safety
 *
 * `backend_kind` must be a NUL-terminated UTF-8 C-string valid for the
 * duration of the call (it is copied), or NULL. Returns an owned
 * `*mut ConnectionRequest` the caller frees exactly once with
 * `ovstorage_destroy_connection_request`, or NULL if `backend_kind` is
 * NULL or contains non-UTF-8 bytes.
 */
ovstorage_connection_request_t *ovstorage_create_connection_request(const char *backend_kind);

/**
 * # Safety
 *
 * `request` must be NULL (a no-op) or a pointer from
 * `ovstorage_create_connection_request` not yet destroyed, or not yet
 * consumed by `ovstorage_add_connection_to_stack` or
 * `ovstorage_add_connection` or `ovstorage_replace_connection`. Passing the
 * value these verbs leave in their
 * slot is always correct: NULL when they took the builder, the builder
 * itself when they did not. It is freed here and must not be used
 * afterwards.
 */
void ovstorage_destroy_connection_request(ovstorage_connection_request_t *request);

/**
 * Set the request's display name. Pass `NULL` to clear.
 *
 * # Safety
 *
 * `request` must be NULL (a no-op) or a valid `*mut ConnectionRequest`
 * not yet consumed. `display_name` must be NULL or a NUL-terminated
 * UTF-8 C-string valid for the duration of the call (it is copied).
 * Non-UTF-8 strings are silently ignored.
 */
void ovstorage_set_connection_request_display_name(ovstorage_connection_request_t *request,
                                                   const char *display_name);

/**
 * # Safety
 *
 * `request` must be NULL (a no-op) or a valid `*mut ConnectionRequest`
 * not yet consumed.
 */
void ovstorage_set_connection_request_persist(ovstorage_connection_request_t *request, bool persist);

/**
 * Add a config entry to the request. On success, the request takes
 * ownership of `value` and the caller's `*value` is invalidated. On
 * failure (null arg, non-UTF-8 key, request already consumed), the
 * caller still owns `value` and must call `ovstorage_destroy_config_value`.
 *
 * Returns `true` on success, `false` on error.
 *
 * # Safety
 *
 * `request` must be NULL or a valid `*mut ConnectionRequest` not yet
 * consumed. `key` must be a NUL-terminated UTF-8 C-string valid for the
 * duration of the call (it is copied). `value` must be NULL or a valid
 * `ovstorage_config_value_t *` from a create function. Only a successful call
 * transfers ownership to the request.
 */
bool ovstorage_add_config_to_connection_request(ovstorage_connection_request_t *request,
                                                const char *key,
                                                ovstorage_config_value_t *value);

/**
 * Add a credential entry to the request. On success, the request
 * takes ownership of `value` and the caller's `*value` is invalidated.
 * On failure (null arg, non-UTF-8 key, request already consumed), the
 * caller still owns `value` and must call `ovstorage_destroy_secret_value`.
 *
 * Returns `true` on success, `false` on error.
 *
 * # Safety
 *
 * `request` must be NULL or a valid `*mut ConnectionRequest` not yet
 * consumed. `key` must be a NUL-terminated UTF-8 C-string valid for the
 * duration of the call (it is copied). `value` must be NULL or a valid
 * `ovstorage_secret_value_t *` from a create function. Only a successful call
 * transfers ownership to the request.
 */
bool ovstorage_add_credential_to_connection_request(ovstorage_connection_request_t *request,
                                                    const char *key,
                                                    ovstorage_secret_value_t *value);

/**
 * # Safety
 *
 * No preconditions. Returns an owned `*mut SecretBundle` the caller frees
 * exactly once with `ovstorage_destroy_secret_bundle`.
 */
ovstorage_secret_bundle_t *ovstorage_create_secret_bundle(void);

/**
 * # Safety
 *
 * `bundle` must be NULL (a no-op) or a pointer from
 * `ovstorage_create_secret_bundle` not yet destroyed, or not yet
 * consumed by `ovstorage_update_connection_credentials`. Passing the
 * value that call leaves in its slot is always correct: NULL when it
 * took the bundle, the bundle itself when it did not. It is freed here
 * and must not be used afterwards.
 */
void ovstorage_destroy_secret_bundle(ovstorage_secret_bundle_t *bundle);

/**
 * Add a credential entry to the bundle. On success, the bundle takes
 * ownership of `value` and the caller's `*value` is invalidated. On
 * failure (null arg, non-UTF-8 key, bundle already consumed), the
 * caller still owns `value` and must call `ovstorage_destroy_secret_value`.
 *
 * Returns `true` on success, `false` on error.
 *
 * # Safety
 *
 * `bundle` must be NULL or a valid `*mut SecretBundle` not yet consumed.
 * `key` must be a NUL-terminated UTF-8 C-string valid for the duration of
 * the call (it is copied). `value` must be NULL or a valid
 * `ovstorage_secret_value_t *` from a create function. Only a successful call
 * transfers ownership to the bundle.
 */
bool ovstorage_add_secret_to_secret_bundle(ovstorage_secret_bundle_t *bundle,
                                           const char *key,
                                           ovstorage_secret_value_t *value);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `options` must be NULL or point to valid `StatOptions`. `cancel` must
 * be NULL or a valid `*const CancelToken`; it may be destroyed after this
 * call returns (the token is cloned internally). `on_complete` must be a
 * valid callback function or NULL (NULL is a no-op — the request is
 * discarded); it fires once on completion (success or error). `user_data`
 * is an opaque context pointer passed to the callback unchanged; only the
 * pointer is copied, so it must remain valid until `on_complete` fires
 * exactly once.
 */
void ovstorage_stat(const ovstorage_layer_handle_t *handle,
                    const char *address,
                    const ovstorage_stat_options_t *options,
                    const ovstorage_cancel_token_t *cancel,
                    ovstorage_info_callback_t on_complete,
                    void *user_data);

/**
 * Drop every cached *metadata* entry at and below `address` — the cached stat
 * and list rows a `metadata_cache` layer holds — in every such layer
 * reachable through the routed backend. Cached object bytes are deliberately
 * left alone: a byte cache serves its rows under a validator this call does
 * not invalidate, so a host asking for a fresh listing keeps paying nothing
 * for bytes that are still correct. The metadata cache matches nodes with
 * userinfo stripped, so one call reaches rows cached through any credential
 * spelling of the address. A `stat` or `list` whose backend fetch was already
 * in flight when the sweep ran does not re-store its pre-sweep answer: the
 * cache fences such fills, and the request after the sweep pays one backend
 * round trip instead of reading resurrected rows until their TTL. The
 * completion status reports dispatch and root layer failures; lower-layer
 * failures that pass through infallible wrappers are logged by those
 * wrappers.
 *
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before dispatch); NULL or
 * invalid UTF-8 completes with `OVSTORAGE_STATUS_INVALID_ARGUMENT`. `cancel`
 * may be NULL or a valid `*const CancelToken`; it is cloned internally.
 * The sweep itself cannot be interrupted: a cancel observed before it starts
 * skips it. A cancel observed when a successful sweep returns reports
 * `OVSTORAGE_STATUS_CANCELLED` although the entries are already dropped; a
 * sweep that fails reports its own error instead.
 * `on_complete` may be NULL: the invalidation still runs (fire-and-forget)
 * and completion — success or error — is not reported. Otherwise it fires
 * exactly once. `user_data` is an opaque context pointer passed to the
 * callback unchanged; only the pointer is copied, so it must remain valid
 * until `on_complete` fires (a NULL `on_complete` never reads it).
 */
void ovstorage_invalidate_cached_metadata_subtree(
    const ovstorage_layer_handle_t *handle,
    const char *address,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_status_callback_t on_complete,
    void *user_data);

/**
 * Read an object, or the byte range `options` selects, into one buffer the
 * callback owns and releases with `ovstorage_destroy_bytes`.
 *
 * A whole-object read (no range in `options`) that resolves to a local file
 * — the built-in file backend's file, or a file a plugin or imported Stack
 * hands back, such as a byte cache hit — is delivered without copying:
 * `bytes.data` points into a read-only mapping of that file, valid until
 * `ovstorage_destroy_bytes`. A cache's pin on the file (see
 * `ovstorage_local_delegate_t`) is held until then too, so eviction and
 * rewrites of the object leave the mapped bytes unchanged. A file that no
 * longer matches the object's size and modification time when it is opened
 * or mapped fails the read with `OVSTORAGE_STATUS_OBJECT_MODIFIED`.
 *
 * The bytes are copied instead for a ranged read, an empty object (which
 * delivers `len == 0`), a file of at most `OVSTORAGE_C_MMAP_MIN_BYTES` bytes
 * (an environment variable, default 65536; 0 lifts the threshold),
 * every read when the environment variable `OVSTORAGE_C_MMAP` is `0`, and
 * a file the platform refuses to map; a refused mapping is not an error.
 * Each runtime copy reads both variables once, the first time a read could
 * be mapped, and keeps those values for the life of the process.
 *
 * A mapping of an unpinned file — the live file the built-in file backend
 * reads — carries that file's hazards for as long as the `Bytes` is held.
 * On both platforms another process writing the file in place changes the
 * mapped bytes, so an unpinned mapping is not a snapshot.
 * - POSIX: truncating the file makes a later access to the truncated part
 *   raise `SIGBUS`. A rewrite through ovstorage replaces the file by rename
 *   and leaves the mapped bytes unchanged.
 * - Windows: truncating the file in place is refused while the view
 *   exists. A rewrite through ovstorage replaces the file by rename, and
 *   whether a mapped file may be replaced depends on the filesystem: the
 *   write either succeeds or fails with `OVSTORAGE_STATUS_PERMISSION_DENIED`,
 *   and the mapped bytes are unchanged either way. Writers are kept out
 *   only between the open and the map, not while the `Bytes` is held.
 * Where a stable snapshot of an unpinned file matters, destroy the `Bytes`
 * before the file is written, or read a copy: set `OVSTORAGE_C_MMAP=0` or
 * read a range.
 *
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `options` must be NULL or point to valid `ReadOptions`. `cancel` must
 * be NULL or a valid `*const CancelToken`; it may be destroyed after this
 * call returns (the token is cloned internally). `on_complete` must be a
 * valid callback function or NULL (NULL is a no-op — the request is
 * discarded); it fires once on completion (success or error). `user_data`
 * is an opaque context pointer passed to the callback unchanged; only the
 * pointer is copied, so it must remain valid until `on_complete` fires
 * exactly once. The callback must not write through `bytes.data`.
 */
void ovstorage_read_bytes(const ovstorage_layer_handle_t *handle,
                          const char *address,
                          const ovstorage_read_options_t *options,
                          const ovstorage_cancel_token_t *cancel,
                          ovstorage_read_bytes_callback_t on_complete,
                          void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `options` must be NULL or point to valid `ReadOptions`. `cancel` must
 * be NULL or a valid `*const CancelToken`; it may be destroyed after this
 * call returns (the token is cloned internally). `on_complete` must be a
 * valid callback function or NULL (NULL is a no-op — the request is
 * discarded); it fires once per stream chunk (including final empty chunk
 * on success), or once on terminal error. `user_data` is an opaque context
 * pointer passed to the callback unchanged; only the pointer is copied, so
 * it must remain valid until the TERMINAL fire, not merely until this call
 * returns.
 */
void ovstorage_read_stream(const ovstorage_layer_handle_t *handle,
                           const char *address,
                           const ovstorage_read_options_t *options,
                           const ovstorage_cancel_token_t *cancel,
                           ovstorage_read_stream_callback_t on_complete,
                           void *user_data);

/**
 * Read an object, or the byte range `options` selects, into a buffer the
 * caller owns. The runtime writes the payload into `dst` without staging it
 * in a buffer of its own: a streamed payload is copied into `dst` chunk by
 * chunk as it arrives, a payload a plugin returns whole is copied into `dst`
 * once, and a local file is read straight into `dst`.
 *
 * The read honours the range, `if_match_etag` and `max_bytes` fields of
 * `options` as `ovstorage_read_bytes` does. Its cap is `dst_len`, or
 * `max_bytes` when that is set and smaller: a payload longer than the cap
 * completes with `OVSTORAGE_STATUS_READ_CAP_EXCEEDED`, which is not retryable,
 * and never as a truncated success. A payload shorter than `dst_len`, such as
 * a range that runs past the end of the object or an empty object, succeeds
 * and reports its length in `bytes_written`.
 *
 * Cancelling `cancel` stops the read between chunks and completes with
 * `OVSTORAGE_STATUS_CANCELLED`.
 *
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `options` must be NULL or point to valid `ReadOptions`. `cancel` must
 * be NULL or a valid `*const CancelToken`; it may be destroyed after this
 * call returns (the token is cloned internally). `dst` must point to
 * `dst_len` writable bytes, or be NULL when `dst_len` is 0; a NULL `dst`
 * with a nonzero `dst_len` completes with `OVSTORAGE_STATUS_INVALID_ARGUMENT`.
 * The runtime writes `dst` from its own threads until `on_complete` fires, so
 * `dst` must stay valid, and the caller must neither read nor write it,
 * until then. `on_complete` must be a valid callback function or NULL (NULL
 * is a no-op — the request is discarded and `dst` is never written); it
 * fires exactly once, normally on a runtime thread. A call refused before
 * dispatch (a NULL handle, a closing Stack, a full runtime queue) fires it on
 * the calling thread before this call returns.
 * `user_data` is an opaque context pointer passed to the callback unchanged;
 * only the pointer is copied, so it must remain valid until `on_complete`
 * fires.
 */
void ovstorage_read_into(const ovstorage_layer_handle_t *handle,
                         const char *address,
                         const ovstorage_read_options_t *options,
                         const ovstorage_cancel_token_t *cancel,
                         void *dst,
                         size_t dst_len,
                         ovstorage_read_into_callback_t on_complete,
                         void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `options` must be NULL or point to valid `ReadOptions`. `cancel` must
 * be NULL or a valid `*const CancelToken`; it may be destroyed after this
 * call returns (the token is cloned internally). `on_complete` must be a
 * valid callback function or NULL (NULL is a no-op — the request is
 * discarded); it fires once on completion (success or error). `user_data`
 * is an opaque context pointer passed to the callback unchanged; only the
 * pointer is copied, so it must remain valid until `on_complete` fires
 * exactly once.
 *
 * On `Ok` the callback owns the delegate. Whether its file is pinned for
 * the delegate's lifetime or names the live source file is reported by
 * `ovstorage_is_local_delegate_pinned`; see `ovstorage_local_delegate_t`.
 */
void ovstorage_read_local_file(const ovstorage_layer_handle_t *handle,
                               const char *address,
                               const ovstorage_read_options_t *options,
                               const ovstorage_cancel_token_t *cancel,
                               ovstorage_read_local_file_callback_t on_complete,
                               void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning). `data`
 * must either be NULL (when len is 0) or point to readable bytes for [0,
 * len); the bytes are copied before spawning, so the caller may free the
 * buffer immediately. `options` must be NULL or point to valid
 * `WriteOptions`. `cancel` must be NULL or a valid `*const CancelToken`;
 * it may be destroyed after this call returns (the token is cloned
 * internally). `on_complete` must be a valid callback function or NULL
 * (NULL is a no-op — the request is discarded); it fires once on
 * completion (success or error). `user_data` is an opaque context pointer
 * passed to the callback unchanged; only the pointer is copied, so it must
 * remain valid until `on_complete` fires exactly once.
 */
void ovstorage_write(const ovstorage_layer_handle_t *handle,
                     const char *address,
                     const uint8_t *data,
                     size_t len,
                     const ovstorage_write_options_t *options,
                     const ovstorage_cancel_token_t *cancel,
                     ovstorage_info_callback_t on_complete,
                     void *user_data);

/**
 * Store a caller-produced chunk stream without buffering the whole object.
 *
 * Ownership of `*stream` moves to the operation exactly when this function
 * zeroes the slot. A prologue rejection leaves it untouched; after transfer,
 * the library calls its `drop` callback exactly once.
 *
 * # Safety
 *
 * `handle`, `address`, `options`, `cancel`, `on_complete`, and `user_data`
 * follow `ovstorage_write`. `stream` must be NULL or point to a writable,
 * initialized `ovstorage_write_stream_t` slot whose `next` and `drop` callbacks
 * remain callable until `drop` fires. A NULL callback makes this a no-op and
 * leaves the stream untouched.
 */
void ovstorage_write_stream(const ovstorage_layer_handle_t *handle,
                            const char *address,
                            ovstorage_write_stream_t *stream,
                            const ovstorage_write_options_t *options,
                            const ovstorage_cancel_token_t *cancel,
                            ovstorage_info_callback_t on_complete,
                            void *user_data);

/**
 * Request a body-less direct-upload plan.
 *
 * # Safety
 *
 * `handle`, `address`, `options`, `cancel`, and `user_data` follow
 * `ovstorage_write`. `on_complete` may be NULL (a no-op); otherwise it fires
 * exactly once. On success the callback owns `redirects` and must destroy it
 * with `ovstorage_destroy_write_redirect_batch`. Before executing each
 * redirect, the caller MUST apply the freshness, URL-scope, operation,
 * credential-handling, and body-range checks documented on
 * `ovstorage_write_redirect_t`.
 */
void ovstorage_write_redirect(const ovstorage_layer_handle_t *handle,
                              const char *address,
                              const ovstorage_write_options_t *options,
                              const ovstorage_cancel_token_t *cancel,
                              ovstorage_write_redirect_callback_t on_complete,
                              void *user_data);

/**
 * Resume a redirect write after executing every request in `redirects`.
 *
 * # Safety
 *
 * `handle`, `address`, `cancel`, and `user_data` follow `ovstorage_write`.
 * `redirects` must be a live batch returned by this library. `results` must
 * contain exactly one entry per redirect; all nested pointer/length pairs
 * must be readable during this call and are copied before it returns.
 * `captured_body_len` must not exceed the corresponding redirect's
 * `capture_body_max_bytes`. The caller MUST execute redirects only after
 * applying the safety checks documented on `ovstorage_write_redirect_t`.
 * `on_complete` may be NULL (a no-op); otherwise it fires exactly once.
 */
void ovstorage_continue_write(const ovstorage_layer_handle_t *handle,
                              const char *address,
                              const ovstorage_write_redirect_batch_t *redirects,
                              const ovstorage_redirect_result_batch_t *results,
                              const ovstorage_cancel_token_t *cancel,
                              ovstorage_write_step_callback_t on_complete,
                              void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `cancel` must be NULL or a valid `*const CancelToken`; it may be
 * destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op
 * — the request is discarded); it fires once on completion (success or
 * error). `user_data` is an opaque context pointer passed to the callback
 * unchanged; only the pointer is copied, so it must remain valid until
 * `on_complete` fires exactly once.
 */
void ovstorage_delete(const ovstorage_layer_handle_t *handle,
                      const char *address,
                      const ovstorage_cancel_token_t *cancel,
                      ovstorage_status_callback_t on_complete,
                      void *user_data);

/**
 * Stream the entries below `prefix`.
 *
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `prefix` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `options` must be NULL or point to valid `ListOptions`. `cancel` must be
 * NULL or a valid `*const CancelToken`; it may be destroyed after this call
 * returns (the token is cloned internally) and cancelling it ends the
 * stream between entries. `on_event` must be a valid callback function or
 * NULL (NULL is a no-op — the request is discarded); it fires once per
 * entry and then exactly once with `done == true`. `user_data` is an opaque
 * context pointer passed to the callback unchanged; only the pointer is
 * copied, so it must remain valid until the TERMINAL fire, not merely until
 * this call returns.
 */
void ovstorage_list(const ovstorage_layer_handle_t *handle,
                    const char *prefix,
                    const ovstorage_list_options_t *options,
                    const ovstorage_cancel_token_t *cancel,
                    ovstorage_list_entry_callback_t on_event,
                    void *user_data);

/**
 * Stream the retained versions of the object at `address`, in the order
 * `ovstorage_capabilities_t::version_list_order` reports.
 *
 * # Safety
 *
 * `handle`, `address`, `cancel`, `on_event`, and `user_data` follow
 * `ovstorage_list`: one fire per version, then exactly one terminal fire.
 */
void ovstorage_list_versions(const ovstorage_layer_handle_t *handle,
                             const char *address,
                             const ovstorage_cancel_token_t *cancel,
                             ovstorage_list_entry_callback_t on_event,
                             void *user_data);

/**
 * Return metadata for the latest version of an object.
 *
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `options` must be NULL or point to valid `ReadOptions`. `cancel` must be
 * NULL or a valid `*const CancelToken`; it may be destroyed after this
 * call returns (the token is cloned internally). `on_complete` must be a
 * valid callback function or NULL (NULL is a no-op — the request is
 * discarded); it fires once on completion (success or error). `user_data`
 * is an opaque context pointer passed to the callback unchanged; only the
 * pointer is copied, so it must remain valid until `on_complete` fires
 * exactly once. The callback owns the returned `Info*` on success and must
 * free it with `ovstorage_destroy_info`.
 */
void ovstorage_get_latest_version(const ovstorage_layer_handle_t *handle,
                                  const char *address,
                                  const ovstorage_read_options_t *options,
                                  const ovstorage_cancel_token_t *cancel,
                                  ovstorage_info_callback_t on_complete,
                                  void *user_data);

/**
 * Subscribe to changes below `prefix`.
 *
 * Subscription callbacks run on the Stack's runtime worker threads, in order
 * and serialized per subscription. A slow callback delays its own subscription;
 * other subscriptions have independent queues. Overflow yields `Lapsed`, then
 * delivery resumes. Callbacks must return promptly and must not destroy the
 * Stack. Argument validation and allocation failures may complete inline.
 *
 * # Safety
 *
 * `handle`, `prefix`, `cancel`, and `user_data` follow the other asynchronous
 * object operations. `options` may be NULL for defaults. `on_complete` may
 * be NULL (a no-op); otherwise it remains callable until its terminal `done`
 * fire.
 */
void ovstorage_watch_directory(const ovstorage_layer_handle_t *handle,
                               const char *prefix,
                               const ovstorage_watch_directory_options_t *options,
                               const ovstorage_cancel_token_t *cancel,
                               ovstorage_watch_directory_callback_t on_complete,
                               void *user_data);

/**
 * Options common to `ovstorage_copy` and `ovstorage_rename`.
 *
 * `no_overwrite` and `if_match_etag` are the two spellings of a destination
 * precondition and are mutually exclusive, matching `ovstorage_write_options_t`
 * exactly: `no_overwrite` means "fail if anything is there", `if_match_etag`
 * means "fail unless what is there is exactly this". Setting both is
 * rejected with `OVSTORAGE_STATUS_INVALID_ARGUMENT`. Leaving both unset (a
 * NULL `options`, or a zeroed struct) means "overwrite whatever is there",
 * which is also this call's behavior when no `options` is given at all --
 * unchanged from before this struct existed.
 */
typedef struct OvStorage_CopyOptions {
  bool no_overwrite;
  /**
   * NUL-terminated etag the destination must currently carry for the copy
   * or rename to proceed; NULL for no precondition. Must be non-empty and
   * valid UTF-8. See `ovstorage_write_options_t::if_match_etag` for why an
   * empty string is rejected rather than treated as "no precondition".
   */
  const char *if_match_etag;
} ovstorage_copy_options_t;

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `src` and `dest`
 * must be NULL or NUL-terminated UTF-8 C-strings (copied before spawning).
 * `options` may be NULL for the default of "overwrite whatever is at
 * `dest`", matching this call's behavior before `options` existed.
 * `cancel` must be NULL or a valid `*const CancelToken`; it may be
 * destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op
 * — the request is discarded); it fires once on completion (success or
 * error). `user_data` is an opaque context pointer passed to the callback
 * unchanged; only the pointer is copied, so it must remain valid until
 * `on_complete` fires exactly once.
 */
void ovstorage_copy(const ovstorage_layer_handle_t *handle,
                    const char *src,
                    const char *dest,
                    const ovstorage_copy_options_t *options,
                    const ovstorage_cancel_token_t *cancel,
                    ovstorage_info_callback_t on_complete,
                    void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `src` and `dest`
 * must be NULL or NUL-terminated UTF-8 C-strings (copied before spawning).
 * `options` may be NULL for the default of "overwrite whatever is at
 * `dest`", matching this call's behavior before `options` existed.
 * `cancel` must be NULL or a valid `*const CancelToken`; it may be
 * destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op
 * — the request is discarded); it fires once on completion (success or
 * error). `user_data` is an opaque context pointer passed to the callback
 * unchanged; only the pointer is copied, so it must remain valid until
 * `on_complete` fires exactly once.
 */
void ovstorage_rename(const ovstorage_layer_handle_t *handle,
                      const char *src,
                      const char *dest,
                      const ovstorage_copy_options_t *options,
                      const ovstorage_cancel_token_t *cancel,
                      ovstorage_status_callback_t on_complete,
                      void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `cancel` must be NULL or a valid `*const CancelToken`; it may be
 * destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op
 * — the request is discarded); it fires once on completion (success or
 * error). `user_data` is an opaque context pointer passed to the callback
 * unchanged; only the pointer is copied, so it must remain valid until
 * `on_complete` fires exactly once.
 */
void ovstorage_create_directory(const ovstorage_layer_handle_t *handle,
                                const char *address,
                                const ovstorage_cancel_token_t *cancel,
                                ovstorage_info_callback_t on_complete,
                                void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `cancel` must be NULL or a valid `*const CancelToken`; it may be
 * destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op
 * — the request is discarded); it fires once on completion (success or
 * error). `user_data` is an opaque context pointer passed to the callback
 * unchanged; only the pointer is copied, so it must remain valid until
 * `on_complete` fires exactly once.
 */
void ovstorage_delete_directory(const ovstorage_layer_handle_t *handle,
                                const char *address,
                                const ovstorage_cancel_token_t *cancel,
                                ovstorage_status_callback_t on_complete,
                                void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `options` must be NULL or point to valid `UpdateMetadataOptions`.
 * `cancel` must be NULL or a valid `*const CancelToken`; it may be
 * destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op
 * — the request is discarded); it fires once on completion (success or
 * error). `user_data` is an opaque context pointer passed to the callback
 * unchanged; only the pointer is copied, so it must remain valid until
 * `on_complete` fires exactly once.
 */
void ovstorage_update_metadata(const ovstorage_layer_handle_t *handle,
                               const char *address,
                               const ovstorage_update_metadata_options_t *options,
                               const ovstorage_cancel_token_t *cancel,
                               ovstorage_info_callback_t on_complete,
                               void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `address` must be
 * NULL or a NUL-terminated UTF-8 C-string (copied before spawning).
 * `cancel` must be NULL or a valid `*const CancelToken`; it may be
 * destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op
 * — the request is discarded); it fires once on completion (success or
 * error). `user_data` is an opaque context pointer passed to the callback
 * unchanged; only the pointer is copied, so it must remain valid until
 * `on_complete` fires exactly once.
 */
void ovstorage_check_access(const ovstorage_layer_handle_t *handle,
                            const char *address,
                            ovstorage_access_ops_t ops,
                            const ovstorage_cancel_token_t *cancel,
                            ovstorage_check_access_callback_t on_complete,
                            void *user_data);

/**
 * Load a plugin cdylib, returning a handle the caller frees with
 * `ovstorage_destroy_plugin`. Set `allow_test_plugins` only for tests.
 *
 * With several copies of this runtime in one process, a plugin file is
 * loaded by exactly one of them: a Rust plugin image binds to the host
 * identity that initializes it first, and another copy's load of the same
 * file fails with `InvalidArgument` (the plugin logs a `Warn` through
 * that copy's log route). Other copies reach its Layers through
 * `ovstorage_export_handle` / `ovstorage_import_handle`; see the C README's
 * "Several embedded copies of the runtime in one process".
 *
 * # Safety
 *
 * `path` must be a NUL-terminated UTF-8 string valid for the duration
 * of the call (it is copied). `out_plugin` must point at writable
 * storage for one `ovstorage_plugin_t*`; on `Ok` it receives an owned
 * handle the caller frees exactly once with
 * `ovstorage_destroy_plugin`. `out_error` must be NULL or a valid
 * `ovstorage_error_t*`. The named cdylib must be a well-formed ovstorage
 * plugin — its init entry point runs during this call.
 */
ovstorage_status_t ovstorage_load_plugin(const char *path,
                                         bool allow_test_plugins,
                                         ovstorage_plugin_t **out_plugin,
                                         ovstorage_error_t *out_error);

/**
 * # Safety
 *
 * `plugin` must be NULL (a no-op) or a pointer from
 * `ovstorage_load_plugin` not yet destroyed; it is freed here and
 * must not be used afterwards. Registries and Stacks hold their own
 * clones of the plugin's factories (which keep the cdylib mapped), so
 * they stay valid after the plugin handle is destroyed.
 */
void ovstorage_destroy_plugin(ovstorage_plugin_t *plugin);

/**
 * Create a registry seeded with the built-in factories. Free with
 * `ovstorage_destroy_registry`.
 *
 * # Safety
 *
 * No preconditions. The returned registry is owned by the caller and
 * must be freed exactly once with `ovstorage_destroy_registry`.
 */
ovstorage_registry_t *ovstorage_create_registry(void);

/**
 * # Safety
 *
 * `registry` must be NULL (a no-op) or a pointer from
 * `ovstorage_create_registry` not yet destroyed; it is freed here
 * and must not be used afterwards. Stacks keep clones of the factories
 * they resolved through it, so destroying the registry does not
 * invalidate declared layers or built handles.
 */
void ovstorage_destroy_registry(ovstorage_registry_t *registry);

/**
 * Register every kind a loaded plugin advertises into the registry. The
 * plugin handle is borrowed (its factory `Arc`s are cloned), so the
 * caller still owns and must free it.
 *
 * # Safety
 *
 * `registry` must be a live pointer from `ovstorage_create_registry`
 * with no concurrent access during the call. `plugin` must be a live
 * pointer from `ovstorage_load_plugin`; it is borrowed, so the
 * caller still owns it and frees it later. `out_error` must be NULL or
 * a valid `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_add_plugin_to_registry(ovstorage_registry_t *registry,
                                                    const ovstorage_plugin_t *plugin,
                                                    ovstorage_error_t *out_error);

/**
 * Inspect the Layer kinds a plugin provides for discovery / config UIs,
 * without composing them into a Stack. Free the list with
 * `ovstorage_destroy_kind_descriptor_list`.
 *
 * In the current ABI the kind descriptors live in the plugin's init
 * result, so this opens the cdylib and runs its init, but never
 * instantiates a Layer. The descriptors are identity-only today
 * (`kind`/`layer_type`/`display_name`); schemas are empty until the
 * manifest carries them.
 *
 * WARNING: each call permanently pins the cdylib for the rest of the
 * process lifetime (the mapping is never unloaded). Inspect a given
 * plugin once; do not poll this or re-scan a plugin directory on a
 * refresh loop, or each call leaks a mapped cdylib.
 *
 * # Safety
 *
 * `path` must be a NUL-terminated UTF-8 string valid for the duration
 * of the call (it is copied). `out_list` must point at writable
 * storage for one `ovstorage_kind_descriptor_list_t*`; on `Ok` it receives
 * an owned list the caller frees exactly once with
 * `ovstorage_destroy_kind_descriptor_list`. `out_error` must be NULL
 * or a valid `ovstorage_error_t*`. The named cdylib must be a
 * well-formed ovstorage plugin — its init entry point runs during this
 * call.
 */
ovstorage_status_t ovstorage_inspect_plugin(const char *path,
                                            bool allow_test_plugins,
                                            ovstorage_kind_descriptor_list_t **out_list,
                                            ovstorage_error_t *out_error);

/**
 * # Safety
 *
 * `list` must be NULL (a no-op) or a pointer from
 * `ovstorage_inspect_plugin` not yet destroyed; it is freed here.
 * Every `kind` / `display_name` slice previously returned by the item
 * accessors borrows from `list` and dangles afterwards.
 */
void ovstorage_destroy_kind_descriptor_list(ovstorage_kind_descriptor_list_t *list);

/**
 * Number of kind descriptors in `list`; 0 if `list` is NULL.
 *
 * # Safety
 *
 * `list` must be NULL or a valid `ovstorage_kind_descriptor_list_t*`.
 */
size_t ovstorage_get_kind_descriptor_list_len(const ovstorage_kind_descriptor_list_t *list);

/**
 * `layer_type` of item `index`: `0`=Backend, `1`=Wrapper, `2`=Router,
 * `-1` if out of range.
 *
 * # Safety
 *
 * `list` must be NULL or a valid `ovstorage_kind_descriptor_list_t*`.
 */
int32_t ovstorage_get_kind_descriptor_list_item_layer_type(const ovstorage_kind_descriptor_list_t *list,
                                                           size_t index);

/**
 * Borrowed `kind` of item `index` as a `(ptr, *out_len)` byte slice —
 * **not** NUL-terminated. Read exactly `*out_len` bytes; do not call
 * `strlen` / `strcpy` / `printf("%s")` on it (the bytes run on into
 * unrelated descriptor storage). Valid until the list is destroyed;
 * returns `NULL` with `*out_len = 0` if `index` is out of range or the
 * value contains an interior NUL. Copy if you need to retain it.
 *
 * # Safety
 *
 * `list` must be NULL or a valid `ovstorage_kind_descriptor_list_t*`.
 * `out_len` must be NULL or point at writable storage for one `size_t`
 * — pass it: without the length the non-NUL-terminated result cannot
 * be read safely. The returned pointer borrows from `list`; do not
 * free it or read it after the list is destroyed.
 */
const char *ovstorage_get_kind_descriptor_list_item_kind(const ovstorage_kind_descriptor_list_t *list,
                                                         size_t index,
                                                         size_t *out_len);

/**
 * Borrowed `display_name` of item `index` as a `(ptr, *out_len)` byte
 * slice; see `ovstorage_get_kind_descriptor_list_item_kind` for the
 * (non-NUL-terminated) slice contract and lifetime rules.
 *
 * # Safety
 *
 * Same contract as `ovstorage_get_kind_descriptor_list_item_kind`:
 * `list` must be NULL or a valid `ovstorage_kind_descriptor_list_t*`;
 * `out_len` must be NULL or point at writable storage for one
 * `size_t`; the returned pointer borrows from `list` and must not be
 * freed or read after the list is destroyed.
 */
const char *ovstorage_get_kind_descriptor_list_item_display_name(const ovstorage_kind_descriptor_list_t *list,
                                                                 size_t index,
                                                                 size_t *out_len);

/**
 * Parse an immutable Stack configuration from a TOML document.
 *
 * Only the top-level `[ovstorage]` table is consumed. A valid document with
 * no such table produces an empty configuration. This programmatic loader
 * does not read `OVSTORAGE__*` environment variables; use
 * `ovstorage_create_stack_config_from_toml_path` for the operator-facing overlay.
 *
 * # Safety
 *
 * `toml` must be a NUL-terminated UTF-8 string valid for the duration of the
 * call. `out_config` must point at writable storage for one
 * `ovstorage_stack_config_t*`; it is set to NULL before validation and receives
 * an owned handle only on `Ok`. `out_error` must be NULL or a valid
 * `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_create_stack_config_from_toml_string(
    const char *toml,
    ovstorage_stack_config_t **out_config,
    ovstorage_error_t *out_error);

/**
 * Load an immutable Stack configuration from a UTF-8 TOML file and merge the
 * process environment's `OVSTORAGE__` overlay. The prefix is removed, ASCII
 * keys are lowercased, and `__` separates nested keys: for example,
 * `OVSTORAGE__ROOT` targets `ovstorage.root` and
 * `OVSTORAGE__LAYERS__FILES__ROOT` targets
 * `ovstorage.layers.files.root`. Environment values use Figment-style
 * scalar/array/table inference for the documented forms; otherwise they remain
 * strings. Prefix matching is ASCII case-insensitive, key paths after the
 * prefix must be ASCII, and values must be UTF-8. Overlapping table paths are
 * merged. When multiple environment names canonicalize to one path, the later
 * process-environment entry replaces the earlier one.
 *
 * # Safety
 *
 * `path` must be a NUL-terminated UTF-8 path valid for the duration of the
 * call. `out_config` and `out_error` have the same contract as
 * `ovstorage_create_stack_config_from_toml_string`.
 */
ovstorage_status_t ovstorage_create_stack_config_from_toml_path(
    const char *path,
    ovstorage_stack_config_t **out_config,
    ovstorage_error_t *out_error);

/**
 * Try the first regular file at `./ovstorage.toml`, then
 * `$XDG_CONFIG_HOME/ovstorage/ovstorage.toml`, or
 * `$HOME/.config/ovstorage/ovstorage.toml` when `XDG_CONFIG_HOME` is unset.
 * A discovered file is loaded with the same `OVSTORAGE__` overlay as
 * `ovstorage_create_stack_config_from_toml_path`. When neither candidate exists the
 * call succeeds and leaves `*out_config == NULL`. This core helper does not
 * inspect the host-level `OVSTORAGE_CONFIG` selection variable.
 *
 * # Safety
 *
 * `out_config` and `out_error` have the same contract as
 * `ovstorage_create_stack_config_from_toml_string`.
 */
ovstorage_status_t ovstorage_create_stack_config_from_default_path(
    ovstorage_stack_config_t **out_config,
    ovstorage_error_t *out_error);

/**
 * Destroy an owned parsed Stack configuration. Parser storage, including any
 * literal credentials, is cleared before release. Null pointers are safe and
 * do nothing.
 *
 * # Safety
 *
 * `config` must be NULL or an owned handle returned by an
 * `ovstorage_create_stack_config_from_*` loader and not already destroyed.
 */
void ovstorage_destroy_stack_config(ovstorage_stack_config_t *config);

/**
 * Build a parsed configuration through the same Stack builder and registry
 * factory-resolution path as the imperative C API. Layer kinds are resolved
 * only from `registry`; this function does not load plugins implicitly.
 *
 * The configuration and registry are borrowed and reusable after return.
 * An empty configuration builds an Unsupported root, matching the Rust
 * `build_stack` empty-Stack behavior. Connections without any configured
 * layers are rejected.
 *
 * # Safety
 *
 * `config` must be a live parsed configuration and `registry` a live
 * registry. `options` must be NULL or point to a valid
 * `ovstorage_stack_build_options_t`. `out_handle` must point at writable storage
 * for one `ovstorage_layer_handle_t*`; it is set to NULL before validation and
 * receives an owned handle only on `Ok`. `out_error` must be NULL or a valid
 * `ovstorage_error_t*`. This is blocking and must not be called from an
 * ovstorage runtime worker thread.
 */
ovstorage_status_t ovstorage_build_stack_from_config_sync(
    const ovstorage_stack_config_t *config,
    const ovstorage_registry_t *registry,
    const ovstorage_stack_build_options_t *options,
    ovstorage_layer_handle_t **out_handle,
    ovstorage_error_t *out_error);

/**
 * Asynchronously build a parsed configuration. Translation into an
 * independent Stack builder completes before this function returns, so
 * `config` and `registry` need only remain valid for the call. A translation
 * or argument error fires `on_complete` inline. Otherwise completion follows
 * `ovstorage_build_stack`; the internal builder is always reclaimed.
 *
 * # Safety
 *
 * `config`, `registry`, `options`, `cancel`, `on_complete`, and `user_data`
 * follow the corresponding contracts of `ovstorage_build_stack_from_config_sync`
 * and `ovstorage_build_stack`. `on_complete == NULL` is a no-op.
 */
void ovstorage_build_stack_from_config(
    const ovstorage_stack_config_t *config,
    const ovstorage_registry_t *registry,
    const ovstorage_stack_build_options_t *options,
    const ovstorage_cancel_token_t *cancel,
    ovstorage_stack_build_callback_t on_complete,
    void *user_data);

/**
 * Create an empty Stack builder. Free with `ovstorage_destroy_stack`
 * (or hand to `ovstorage_build_stack_sync`, which consumes it).
 *
 * # Safety
 *
 * No preconditions. The returned builder is owned by the caller and is
 * released exactly once: by `ovstorage_destroy_stack`, or by the
 * consume-on-success path of `ovstorage_build_stack_sync` /
 * `ovstorage_build_stack` (on error or cancellation those
 * leave it owned by the caller).
 */
ovstorage_stack_t *ovstorage_create_stack(void);

/**
 * # Safety
 *
 * `stack` must be NULL (a no-op) or a pointer from
 * `ovstorage_create_stack` that has not already been released —
 * neither destroyed before, nor consumed by a *successful*
 * `ovstorage_build_stack_sync` / `ovstorage_build_stack` build
 * (after a failed or cancelled build the caller still owns it and
 * frees it here). It must not have an async build in flight: wait for
 * `on_complete` before destroying.
 */
void ovstorage_destroy_stack(ovstorage_stack_t *stack);

/**
 * Declare a named Layer instance of `kind`, resolved through `registry`.
 * The instance's `layer_type` comes from the registered factory's
 * descriptor. Add instance configuration with
 * `ovstorage_add_layer_config_to_stack`.
 * Successful calls also copy each registered backend kind and whether its
 * schema declares `persistence_id`, including kinds with no layer.
 * Later calls update matching snapshots from the supplied registry;
 * factories pinned by declared layers take precedence over these snapshots.
 *
 * # Safety
 *
 * `stack` must be a live builder from `ovstorage_create_stack` with
 * no concurrent access and no async build in flight. `registry` must
 * be a live pointer from `ovstorage_create_registry`; it is borrowed
 * (the resolved factory is retained and backend eligibility is copied), so
 * it may be destroyed afterwards. `instance_id` and `kind` must be
 * NUL-terminated UTF-8 strings valid for the duration of the call
 * (they are copied). `out_error` must be NULL or a valid
 * `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_add_layer_to_stack(ovstorage_stack_t *stack,
                                                const ovstorage_registry_t *registry,
                                                const char *instance_id,
                                                const char *kind,
                                                ovstorage_error_t *out_error);

/**
 * Declare product identity for every backend. Wrappers receive it when
 * their schemas declare both reserved product keys. Strings are copied.
 * NULL means absent. Call before building. Backend layers retain the
 * declaration for static/runtime connections, probes and anonymous fallback.
 * A version without a name emits no token; both NULL clears the declaration.
 * Stack values override the reserved per-layer and per-connection keys.
 */
ovstorage_status_t ovstorage_set_stack_product_info(
    ovstorage_stack_t *stack,
    const char *product_name,
    const char *product_version,
    ovstorage_error_t *out_error);

/**
 * Declare a durable credential persistence ID for in-process co-tenants.
 * The string is copied; NULL or empty clears the declaration. Call before
 * building. Before dispatch, the ID is applied to build-time, runtime and
 * probe connection requests whose kind descriptor declares `persistence_id`
 * and whose config does not already spell that key. Explicit values, including
 * an empty string, take precedence.
 * Eligibility uses backend kind names and schema eligibility copied from
 * registries supplied to `ovstorage_add_layer_to_stack`. Pinned layer factories
 * take precedence. A kind outside those snapshots receives no injection.
 *
 * Leading or trailing Unicode whitespace is refused with InvalidArgument;
 * plugins re-validate using the shared Rust `validate_persistence_id` rule.
 * This is credential hygiene for co-tenants, not a security boundary.
 *
 * # Safety
 *
 * `stack` must be a live builder with no concurrent access and no async build
 * in flight. `persistence_id` must be NULL or a NUL-terminated UTF-8 string
 * valid for the duration of the call. `out_error` must be NULL or a valid
 * `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_set_stack_persistence_id(
    ovstorage_stack_t *stack,
    const char *persistence_id,
    ovstorage_error_t *out_error);

/**
 * Add or replace one configuration value on a declared Layer instance.
 *
 * The Stack takes ownership of `value` only on success. A replacement
 * destroys the previous value for the same key. Layer configuration is
 * distinct from backend connection configuration: factories receive these
 * values while creating the Layer.
 *
 * # Safety
 *
 * `stack` must be a live builder with no concurrent access and no async build
 * in flight. `instance_id` and `key` must be NUL-terminated UTF-8 strings
 * valid for the duration of the call. `value` must be a live handle from an
 * `ovstorage_create_config_value_from_*` function; the caller retains it when this
 * function fails. `out_error` must be NULL or a valid `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_add_layer_config_to_stack(
    ovstorage_stack_t *stack,
    const char *instance_id,
    const char *key,
    ovstorage_config_value_t *value,
    ovstorage_error_t *out_error);

/**
 * Name the application-facing root Layer instance.
 *
 * # Safety
 *
 * `stack` must be a live builder from `ovstorage_create_stack` with
 * no concurrent access and no async build in flight. `instance_id`
 * must be a NUL-terminated UTF-8 string valid for the duration of the
 * call (it is copied). `out_error` must be NULL or a valid
 * `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_set_stack_root(ovstorage_stack_t *stack,
                                            const char *instance_id,
                                            ovstorage_error_t *out_error);

/**
 * Record the `inner` edge of a wrapper Layer. Validates that
 * `wrapper_id` was declared with `layer_type = wrapper`.
 *
 * # Safety
 *
 * `stack` must be a live builder from `ovstorage_create_stack` with
 * no concurrent access and no async build in flight. `wrapper_id` and
 * `inner_id` must be NUL-terminated UTF-8 strings valid for the
 * duration of the call (they are copied). `out_error` must be NULL or
 * a valid `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_set_stack_inner(ovstorage_stack_t *stack,
                                             const char *wrapper_id,
                                             const char *inner_id,
                                             ovstorage_error_t *out_error);

/**
 * Record the `children` edges of a router Layer. Validates that
 * `router_id` was declared with `layer_type = router`.
 *
 * # Safety
 *
 * `stack` must be a live builder from `ovstorage_create_stack` with
 * no concurrent access and no async build in flight. `router_id` must
 * be a NUL-terminated UTF-8 string valid for the duration of the call.
 * `child_ids` may be NULL only when `child_count` is 0; otherwise it
 * must point to `child_count` pointers, each a NUL-terminated UTF-8
 * string, all valid for the duration of the call (they are copied).
 * `out_error` must be NULL or a valid `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_set_stack_children(ovstorage_stack_t *stack,
                                                const char *router_id,
                                                const char *const *child_ids,
                                                size_t child_count,
                                                ovstorage_error_t *out_error);

/**
 * Record a connection owned by the Layer named `target`, taking ownership
 * of the `request` builder (the backend kind, config, credentials, persist
 * flag, and display name).
 *
 * Ownership moves through the slot, not through the status: `*request` is
 * set to NULL if and only if this call took the builder. So the caller's
 * cleanup is unconditional —
 *
 * ```c
 * ovstorage_connection_request_t *request = ovstorage_create_connection_request("file");
 * ovstorage_add_connection_to_stack(stack, "files", &request, &error);
 * ovstorage_destroy_connection_request(request);
 * ```
 *
 * — which frees a builder this call declined and is a no-op on the NULL
 * left behind by one it took. Nothing has to be inferred from the status,
 * and a caller that reuses `request` after a failure is reusing exactly
 * the builder it still owns.
 *
 * # Safety
 *
 * `stack` must be a live builder from `ovstorage_create_stack` with
 * no concurrent access and no async build in flight. `target` must be
 * a NUL-terminated UTF-8 string valid for the duration of the call.
 * `request` must be NULL (rejected with `InvalidArgument`) or point to a
 * writable slot holding NULL (also rejected) or a live, unconsumed handle
 * from `ovstorage_create_connection_request`. `out_error` must be NULL or
 * a valid `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_add_connection_to_stack(ovstorage_stack_t *stack,
                                                     const char *target,
                                                     ovstorage_connection_request_t **request,
                                                     ovstorage_error_t *out_error);

/**
 * Finalize the Stack and return the root `ovstorage_layer_handle_t*` (free
 * with `ovstorage_destroy_layer_handle`). Consumes `stack` on success;
 * on error the caller still owns it. A build-phase failure zeroes recorded
 * credentials (secret hygiene) and then rejects a retry with
 * `InvalidArgument` for every connection that carried secrets — recover by
 * destroying the Stack and rebuilding it with fresh credentials.
 * Connections without credentials retry unchanged, and a prologue
 * rejection leaves the builder untouched.
 *
 * This is the explicitly blocking compatibility adapter over the async
 * build path: it drives `ovstorage_build_stack`'s work to
 * completion on the process-global runtime before returning, so it must
 * not be called from a thread already inside that runtime. Callers that
 * own an event loop should prefer the async entry point.
 *
 * # Safety
 *
 * `stack` must be a live builder from `ovstorage_create_stack` with
 * no concurrent access and no async build in flight; on success it is
 * consumed (freed) and must not be used or destroyed afterwards, on
 * *any* error the caller still owns it. `options` must be NULL or
 * point to a valid `ovstorage_stack_build_options_t`, valid for the
 * duration of the call.
 * `out_handle` must point at writable storage for one
 * `ovstorage_layer_handle_t*`; on `Ok` it receives an owned handle the
 * caller frees exactly once with `ovstorage_destroy_layer_handle`.
 * `out_error` must be NULL or a valid `ovstorage_error_t*`. Must not be
 * called from a runtime worker thread (it blocks on the process-global
 * runtime); use `ovstorage_build_stack` there.
 *
 * NOTE: this verb does NOT use the slot idiom. `ovstorage_add_connection`,
 * `ovstorage_replace_connection`,
 * `ovstorage_update_connection_credentials` and
 * `ovstorage_add_connection_to_stack` take their handle through a `**` slot and
 * NULL it exactly when they take ownership, so a caller can always finish with
 * one unconditional destroy. This one consumes the Stack on `Ok` ONLY, and
 * leaves the caller's pointer dangling. Do not generalise the unconditional
 * destroy to it: `ovstorage_destroy_stack` after a successful build is a
 * double free.
 */
ovstorage_status_t ovstorage_build_stack_sync(ovstorage_stack_t *stack,
                                              const ovstorage_stack_build_options_t *options,
                                              ovstorage_layer_handle_t **out_handle,
                                              ovstorage_error_t *out_error);

/**
 * Finalize the Stack asynchronously, delivering the built root
 * `ovstorage_layer_handle_t*` through `on_complete` without blocking the
 * caller thread. This is the non-blocking sibling of
 * `ovstorage_build_stack_sync`: it marshals the builder on the calling thread,
 * spawns the build onto the process-global runtime, and never calls
 * `block_on`, so it is safe to invoke from inside that runtime (e.g. an
 * async host wiring up nested Stacks).
 *
 * Ownership of `stack`:
 * - On a prologue error (null `stack`, a runtime-build failure, or an
 *   unset root), the callback
 *   fires inline with the error and `stack` is NOT consumed — the caller
 *   still owns it and must free it with `ovstorage_destroy_stack` (or fix
 *   and retry).
 * - On a successful build the builder is consumed (freed) before the
 *   callback fires with `OVSTORAGE_STATUS_OK` and the owned `*mut LayerHandle`; the
 *   caller must NOT call `ovstorage_destroy_stack` on it afterwards.
 * - On a build-phase error or cancellation the callback fires with the
 *   error / `OVSTORAGE_STATUS_CANCELLED` and `handle == NULL`, and the builder is
 *   not consumed. Whether it is still REUSABLE follows the same rule as the
 *   blocking `ovstorage_build_stack_sync`: recorded credentials are zeroed on any
 *   path that reaches the build epilogue (secret hygiene), and a retry is
 *   then rejected with `InvalidArgument` for every connection that carried
 *   secrets — recover by destroying the Stack and rebuilding with fresh
 *   credentials.
 *
 * Cancelling `cancel` before the build starts completes with
 * `OVSTORAGE_STATUS_CANCELLED` and leaves the builder untouched. Cancelling
 * once the build is under way is subject to the same credential handling as a
 * build-phase error. A layer that ignores the cancel token it is handed and
 * stays parked does not hold up the callback: the runtime stops waiting on
 * the parked step and reports `OVSTORAGE_STATUS_CANCELLED`. The abandoned
 * layer is released later, once it finally completes the call it was left
 * running, and its cancel token fires on the way out so a cooperative plugin
 * learns the call was abandoned. A layer that never completes that
 * call is never released: it, the factory behind it, and the plugin mapping
 * that factory keeps loaded are pinned for the life of the process, because
 * the ABI has no verb that retracts an in-flight call and dropping the layer
 * under one would free state the plugin is still using. Two further pure-C
 * caveats: a factory that parks inside layer construction itself
 * (`create_backend` / `create_wrapper` / `create_router`, which are
 * synchronous and receive no token) still blocks the build, and
 * `ovstorage_request_cancellation` runs every subscriber on the calling
 * thread, so a plugin cancellation callback that blocks delays the build's
 * own wakeup.
 *
 * `stack` and every request/config/secret handle recorded into it (via the
 * stack builder calls) must remain alive and untouched by the
 * caller until `on_complete` fires; the build reads the builder from the
 * spawned task.
 *
 * # Safety
 *
 * `stack` must be a live `*mut Stack` from `ovstorage_create_stack` and
 * must not be mutated, freed, or built again until `on_complete` fires.
 * `options` (if non-null) and `cancel` (if non-null) must point to valid
 * instances for the duration of this call; `cancel` may be destroyed after
 * this call returns (the token is cloned internally). `on_complete` must be
 * a valid callback function or NULL (NULL is a no-op — the request is
 * discarded). `user_data` is an opaque context pointer passed to
 * `on_complete`, which may run on a runtime worker thread; only the pointer
 * is copied, so it must remain valid until `on_complete` fires exactly once.
 *
 * NOTE: this verb does NOT use the slot idiom. `ovstorage_add_connection`,
 * `ovstorage_replace_connection`,
 * `ovstorage_update_connection_credentials` and
 * `ovstorage_add_connection_to_stack` take their handle through a `**` slot and
 * NULL it exactly when they take ownership, so a caller can always finish with
 * one unconditional destroy. This one consumes the Stack on `Ok` ONLY, and
 * leaves the caller's pointer dangling. Do not generalise the unconditional
 * destroy to it: `ovstorage_destroy_stack` after a successful build is a
 * double free.
 */
void ovstorage_build_stack(ovstorage_stack_t *stack,
                           const ovstorage_stack_build_options_t *options,
                           const ovstorage_cancel_token_t *cancel,
                           ovstorage_stack_build_callback_t on_complete,
                           void *user_data);

/**
 * # Safety
 *
 * `handle` must be NULL (a no-op) or an owned `ovstorage_layer_handle_t*`
 * — from `ovstorage_build_stack_sync`, an `ovstorage_build_stack`
 * callback, or `ovstorage_import_handle` — not yet destroyed; it is
 * freed here and must not be used afterwards. Each async op clones the
 * root and runtime during the call that receives the handle, so
 * operations already dispatched run to completion — but no thread may
 * still be inside an `ovstorage_*` call that was passed `handle` when
 * it is destroyed.
 */
void ovstorage_destroy_layer_handle(ovstorage_layer_handle_t *handle);

/**
 * Destroy an independently owned `Connection` snapshot. Null pointers are
 * safe and do nothing.
 *
 * # Safety
 *
 * `connection` must be NULL or an independently owned connection delivered
 * through a connection callback. Do not pass an item borrowed from a list.
 */
void ovstorage_destroy_connection(ovstorage_connection_t *connection);

/**
 * Destroy an owned `ConnectionList` snapshot. Null pointers are safe and do
 * nothing.
 *
 * # Safety
 *
 * `list` must be NULL or a valid `*mut ConnectionList` from
 * `ovstorage_list_connections`. Its inline items are borrowed and must not
 * be individually destroyed.
 */
void ovstorage_destroy_connection_list(ovstorage_connection_list_t *list);

/**
 * Validate a connection request against the Layer named by `target` without
 * registering it. The request builder is borrowed and remains owned by the
 * caller after the call returns and after completion. The product identity
 * declared with `ovstorage_set_stack_product_info` is applied to the copied
 * config before dispatch, replacing any reserved `ovstorage_product_name` /
 * `ovstorage_product_version` keys the request carries.
 *
 * # Safety
 *
 * `handle` must be a live `ovstorage_layer_handle_t*` from
 * `ovstorage_build_stack_sync`. `target` must be NULL or a valid C-string
 * pointer. `request` must be NULL or a valid, not-yet-consumed
 * `ovstorage_connection_request_t*`; it must remain valid only for the duration
 * of this call because its contents are copied before dispatch. `cancel`
 * must be NULL or a valid `*const ovstorage_cancel_token_t`; it may be destroyed
 * after this call returns. `on_complete` must be a valid callback function or
 * NULL (NULL is a no-op). `user_data` must remain valid until `on_complete`
 * fires exactly once. The callback owns the returned `Connection*` on success
 * and must free it with `ovstorage_destroy_connection`.
 */
void ovstorage_probe(const ovstorage_layer_handle_t *handle,
                     const char *target,
                     const ovstorage_connection_request_t *request,
                     const ovstorage_cancel_token_t *cancel,
                     ovstorage_connection_callback_t on_complete,
                     void *user_data);

/**
 * Register a new connection owned by the Layer named `target`. The
 * result is delivered through `on_complete` as a `*mut Connection` the
 * caller owns and must free with `ovstorage_destroy_connection`. The product
 * identity declared with `ovstorage_set_stack_product_info` is applied to
 * the copied config before dispatch, replacing any reserved
 * `ovstorage_product_name` / `ovstorage_product_version` keys the request
 * carries.
 *
 * Ownership of `request` moves through the slot, not through the status:
 * `*request` is set to NULL if and only if this call took the builder,
 * and the decision is final by the time the call returns — earlier than
 * the callback: the slot is settled before `on_complete` can fire on ANY
 * path, including an inline prologue rejection, so a callback may safely
 * free the object that holds the slot. With a NULL `on_complete` the call
 * is a no-op and leaves the builder in the slot. So the caller's cleanup
 * is unconditional —
 *
 * ```c
 * ovstorage_connection_request_t *request = ovstorage_create_connection_request("s3");
 * ovstorage_add_connection(handle, "backend", &request, NULL, on_complete, ctx);
 * ovstorage_destroy_connection_request(request);
 * ```
 *
 * — which frees a builder this call declined and is a no-op on the NULL
 * left behind by one it took. This is what the status cannot express: a
 * prologue rejection that keeps its hands off the builder and a
 * layer-side error that already consumed it both reach `on_complete` as
 * the same failed result, so a caller reading only the status cannot tell
 * a leak from a double free. The slot tells it.
 *
 * A rejection attributable to the HANDLE or the TARGET (null `handle`,
 * null or non-UTF-8 `target`) leaves a live builder untouched in the slot,
 * so correcting that argument and retrying with the same builder is well
 * defined.
 *
 * A null or already-consumed `*request` is NOT that case. It is a caller
 * bug, not a correctable argument, and such a handle must not be reused.
 * Whether an alias to a consumed builder still points at live memory
 * depends on who consumed it: this call and `ovstorage_build_stack_sync` destroy
 * the builder, so an alias is dangling and touching it is a use-after-free,
 * while `ovstorage_add_connection_to_stack` keeps the builder alive until the
 * Stack is built or destroyed. A caller must not rely on the difference.
 * The slot is left as the caller supplied it purely so this call frees
 * nothing it did not take.
 *
 * # Safety
 *
 * `handle` must be a live `ovstorage_layer_handle_t*` from
 * `ovstorage_build_stack_sync`. `target` must be NULL or a valid C-string
 * pointer. `request` must be NULL or point to a writable slot holding
 * NULL or a valid, not-yet-consumed `*mut ovstorage_connection_request_t`;
 * the slot must stay valid for the duration of the call. `cancel` must be NULL or a valid
 * `*const ovstorage_cancel_token_t`; it may be destroyed after this call
 * returns (the token is cloned internally). `on_complete` must be a valid
 * callback function or NULL (NULL is a no-op). `user_data` is an opaque
 * context pointer passed to the callback; it must remain valid until
 * `on_complete` fires exactly once. The callback receives ownership of the
 * returned `Connection*` on success and must free it with
 * `ovstorage_destroy_connection`, or receives NULL on error.
 */
void ovstorage_add_connection(const ovstorage_layer_handle_t *handle,
                              const char *target,
                              ovstorage_connection_request_t **request,
                              const ovstorage_cancel_token_t *cancel,
                              ovstorage_connection_callback_t on_complete,
                              void *user_data);

/**
 * Replace an incumbent connection on the built Stack root.
 *
 * The owning Layer installs the successor and retires `connection_id` as one
 * operation under its write guard. The successor has a fresh connection id.
 * A rejection before commit leaves the incumbent serving unchanged.
 * `RouteConflict` applies to a third connection's node, not the incumbent's
 * node. If the router discovers a sibling root conflict after the backend
 * commits, it attempts to remove the successor and returns `CommitAmbiguous`:
 * the incumbent is already retired, even when removing the successor succeeds.
 * On `CommitAmbiguous`, re-read `ovstorage_list_connections` and
 * `ovstorage_list_address_roots` before taking further action; do not blindly
 * retry the replacement. An unknown target or id returns `NotFound`. Backends
 * without this verb, including the built-in file backend, return `Unsupported`.
 *
 * The product identity declared with `ovstorage_set_stack_product_info` is
 * applied to the copied config before dispatch, replacing any reserved
 * `ovstorage_product_name` / `ovstorage_product_version` keys.
 *
 * Ownership moves through the slot: `*request` is set to NULL if and only if
 * this call takes the builder. The slot is settled before `on_complete` can
 * fire, including inline rejections, so a callback may free the object that
 * holds the slot. A NULL `on_complete` is a no-op and leaves the slot alone.
 * Always call `ovstorage_destroy_connection_request` on the value left in
 * the slot: it frees a declined builder and is a no-op after transfer, even
 * when the Layer reports an error.
 *
 * Rejections of a null handle or a null or non-UTF-8 target or
 * connection id report `InvalidArgument` inline and leave a live builder
 * untouched, so the caller may correct the argument and retry.
 * A null slot, null builder, or already-consumed builder is a caller bug.
 * The slot stays as supplied so this call frees nothing it did not take.
 * Do not reuse a consumed builder: runtime consumers destroy it, leaving
 * aliases dangling; `ovstorage_add_connection_to_stack` retains it only until
 * the Stack is built or destroyed. A caller must not rely on that difference.
 *
 * # Safety
 *
 * `handle` must be NULL or a live `ovstorage_layer_handle_t*`.
 * `target` and `connection_id` must be NULL or valid C-string pointers.
 * `request` must be NULL or point to a writable slot holding NULL or a valid,
 * not-yet-consumed `ovstorage_connection_request_t*`. The slot must stay valid
 * until the callback fires or this call returns, whichever comes first.
 * `cancel` must be NULL or a valid `const ovstorage_cancel_token_t*`; it may be
 * destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback or NULL (a no-op). `user_data` is
 * passed to the callback and must remain valid until it fires exactly once.
 * The callback receives ownership of the returned `Connection*` on success
 * and must free it with `ovstorage_destroy_connection`, or receives NULL on
 * error.
 */
void ovstorage_replace_connection(const ovstorage_layer_handle_t *handle,
                                  const char *target,
                                  const char *connection_id,
                                  ovstorage_connection_request_t **request,
                                  const ovstorage_cancel_token_t *cancel,
                                  ovstorage_connection_callback_t on_complete,
                                  void *user_data);

/**
 * List the connections currently registered on the built Stack root.
 *
 * Snapshot-only: this delivers the point-in-time snapshot without live
 * updates. `ovstorage_watch_connections` delivers the Layer's update stream.
 * Cancelling `cancel` aborts the in-flight discovery and
 * completes with `OVSTORAGE_STATUS_CANCELLED`.
 *
 * # Safety
 *
 * `handle` must be a live `ovstorage_layer_handle_t*` from
 * `ovstorage_build_stack_sync`. `cancel` must be NULL or a valid
 * `*const ovstorage_cancel_token_t`; it may be destroyed after this call
 * returns (the token is cloned internally). `on_complete` must be a valid
 * callback function or NULL (NULL is a no-op). `user_data` is an opaque
 * context pointer passed to the callback; it must remain valid until
 * `on_complete` fires exactly once. The callback receives ownership of the
 * returned `ConnectionList*` on success and must free it with
 * `ovstorage_destroy_connection_list`, or receives NULL on error.
 */
void ovstorage_list_connections(const ovstorage_layer_handle_t *handle,
                                const ovstorage_cancel_token_t *cancel,
                                ovstorage_connection_list_callback_t on_complete,
                                void *user_data);

/**
 * Watch the connections registered on the built Stack root.
 *
 * This entry point uses the same single multi-fire callback shape as
 * `ovstorage_watch_directory`: events and exactly-once termination share
 * `on_change` and its context. There is no separate terminal callback.
 *
 * The first change event is a Snapshot containing the full ConnectionList.
 * It reflects every change committed before the first incremental event;
 * subsequent Added/Updated/Removed events preserve per-connection commit
 * order. Updated includes authentication-state transitions.
 *
 * Once watch delivery is reserved, change and terminal callbacks run on the
 * watch's own dedicated thread, including the initial Snapshot or an initial
 * listing failure, with at most one callback in flight per watch. A consumer
 * blocked in `on_change` never blocks runtime workers. A separate pull thread
 * fills a bounded queue and coalesces pending Updated events by (target, id),
 * keeping the latest row. Added, Removed, Snapshot, and authentication-state
 * transitions preserve their ordering boundaries. A full queue pauses only
 * that watch's pull thread. When the producer reports lost updates through
 * TransientError, the watch re-lists and replaces its update stream:
 * missed Updated events collapse into the next Snapshot. After an ambiguous
 * Removed with a NULL target, the watch also resyncs to reseed the retained
 * owning-target table. The first resync is immediate; repeated resyncs use
 * cancellable backoff from 100 ms up to one second between re-list attempts.
 * One second without a resync attempt resets the backoff.
 * All resyncs share a limit of eight re-list attempts per watch, including
 * producer TransientError recovery and reconciliation after ambiguous Removed
 * events. A subsequent resync request terminates with ResourceExhausted
 * instead of re-listing or delivering a resync Snapshot. Neither elapsed time
 * nor delivered events replenish this budget.
 *
 * `on_change` fires exactly once with `event == NULL` and `done == true`
 * to terminate the watch. Explicit cancellation supplies an error with
 * `OVSTORAGE_STATUS_CANCELLED`, including cancellation from inside a Snapshot
 * callback. Explicit cancellation observed before terminal delivery takes
 * precedence over concurrent handle destruction. Destroying the handle alone
 * ends the watch successfully (Ended, a NULL error) and delivers the terminal
 * fire before
 * `ovstorage_destroy_layer_handle` returns. A Layer without an update stream
 * ends successfully after the Snapshot, as does normal stream exhaustion.
 * Listing or stream failures supply their error in the terminal fire; a
 * failed initial listing has no preceding Snapshot. No callback follows the
 * terminal fire.
 *
 * # Safety
 *
 * `handle` must be NULL or a live `ovstorage_layer_handle_t*`. `cancel` must be
 * NULL or a valid `ovstorage_cancel_token_t*`; it may be destroyed after this
 * call returns (the token is cloned internally). `on_change == NULL` makes
 * the call a no-op. Otherwise a NULL `handle` reports
 * `OVSTORAGE_STATUS_INVALID_ARGUMENT` in the terminal fire inline.
 * Failures before watch delivery can be reserved may report their terminal
 * fire inline or on a runtime worker; no initial listing is submitted.
 * The callback must remain callable, and `user_data` must remain valid, until
 * the terminal fire returns; the context pointer is passed unchanged.
 * The callback must not destroy the handle synchronously.
 * `on_change` receives the ownership described by
 * `ovstorage_connection_change_event_t`; terminal errors are borrowed only for
 * the duration of the callback.
 */
void ovstorage_watch_connections(const ovstorage_layer_handle_t *handle,
                                 const ovstorage_cancel_token_t *cancel,
                                 ovstorage_connection_change_callback_t on_change,
                                 void *user_data);

/**
 * Remove a registered connection owned by `target` by its id.
 * The durable credential may remain after removal if another live connection
 * shares its stable id, or a durable delete fails; the latter failure is
 * recorded but does not fail removal. Successful deletion does not revoke
 * tokens already issued: they remain valid at the identity provider until they
 * expire, and other processes on this machine may keep serving until their
 * access tokens expire or the server rejects them. Use the provider's
 * revocation or account tools to invalidate credentials there. When deletion
 * runs and succeeds, the stored credential is gone from this machine.
 *
 * # Safety
 *
 * `handle` must be a live `ovstorage_layer_handle_t*` from
 * `ovstorage_build_stack_sync`. `target` and `connection_id` must both be NULL
 * or valid C-string pointers. `cancel` must be NULL or a valid
 * `*const ovstorage_cancel_token_t`; it may be destroyed after this call
 * returns (the token is cloned internally). `on_complete` must be a valid
 * callback function or NULL (NULL is a no-op). `user_data` is an opaque
 * context pointer passed to the callback; it must remain valid until
 * `on_complete` fires exactly once.
 */
void ovstorage_remove_connection(const ovstorage_layer_handle_t *handle,
                                 const char *target,
                                 const char *connection_id,
                                 const ovstorage_cancel_token_t *cancel,
                                 ovstorage_status_callback_t on_complete,
                                 void *user_data);

/**
 * Refresh the credentials on an existing connection owned by `target`,
 * taking ownership of the `credentials` bundle.
 *
 * Ownership moves through the slot, not through the status: `*credentials`
 * is set to NULL if and only if this call took the bundle, and the
 * decision is final by the time the call returns — earlier than the
 * callback: the slot is settled before `on_complete` can fire on ANY path,
 * including an inline prologue rejection, so a callback may safely free the
 * object that holds the slot. With a NULL `on_complete` the call is a no-op
 * and leaves the bundle in the slot. So the caller's cleanup is
 *
 * ```c
 * ovstorage_secret_bundle_t *credentials = ovstorage_create_secret_bundle();
 * ovstorage_update_connection_credentials(
 *     handle, "backend", "id", &credentials, NULL, on_complete, ctx);
 * ovstorage_destroy_secret_bundle(credentials);
 * ```
 *
 * — which zeroes and frees a bundle this call declined and is a no-op on
 * the NULL left behind by one it took. What is at stake here is credential
 * material: a caller that guesses "consumed" and abandons an unconsumed
 * bundle leaves secrets in the heap unwiped, and one that guesses the
 * other way frees a bundle twice. The status cannot tell them apart,
 * because a prologue rejection and a layer-side error both reach
 * `on_complete` as the same failed result. The slot can.
 *
 * A rejection attributable to the HANDLE, the TARGET or the CONNECTION ID
 * (null `handle`, null or non-UTF-8 `target` or `connection_id`) leaves a
 * live bundle untouched in the slot, so correcting that argument and
 * retrying with the same bundle is well defined.
 *
 * A null or already-consumed `*credentials` is NOT that case. It is a
 * caller bug, and such a handle must not be reused: this call destroys the
 * bundle it takes, so an alias to a consumed bundle is dangling and
 * touching it is a use-after-free. The slot is left as supplied purely so
 * this call frees nothing it did not take.
 *
 * # Safety
 *
 * `handle` must be a live `ovstorage_layer_handle_t*` from
 * `ovstorage_build_stack_sync`. `target` and `connection_id` must both be NULL
 * or valid C-string pointers. `credentials` must be NULL or point to a
 * writable slot holding NULL or a valid, not-yet-consumed
 * `*mut ovstorage_secret_bundle_t`; the slot must stay valid for the
 * duration of the call. `cancel` must be NULL or a valid
 * `*const ovstorage_cancel_token_t`; it may be destroyed after this call
 * returns (the token is cloned internally). `on_complete` must be a valid
 * callback function or NULL (NULL is a no-op). `user_data` is an opaque
 * context pointer passed to the callback; it must remain valid until
 * `on_complete` fires exactly once. The callback receives ownership of the
 * returned `Connection*` on success and must free it with
 * `ovstorage_destroy_connection`, or receives NULL on error.
 */
void ovstorage_update_connection_credentials(const ovstorage_layer_handle_t *handle,
                                             const char *target,
                                             const char *connection_id,
                                             ovstorage_secret_bundle_t **credentials,
                                             const ovstorage_cancel_token_t *cancel,
                                             ovstorage_connection_callback_t on_complete,
                                             void *user_data);

/**
 * Patch presentation attributes for one connection. Credentials are not part
 * of this patch; use `ovstorage_update_connection_credentials` for them.
 *
 * # Safety
 *
 * `handle` must be a live `ovstorage_layer_handle_t*`. `target` and
 * `connection_id` must be NULL or valid C-string pointers. `patch` may be
 * NULL (an empty patch) or point to a valid `ovstorage_attribute_patch_t`;
 * present strings and the optional metadata patch are copied before this call
 * returns. `cancel` may be NULL or a valid token and may be destroyed after
 * this call returns. `on_complete` may be NULL (a no-op) or a valid callback;
 * `user_data` must remain valid until it fires exactly once. The callback owns
 * the returned `Connection*` on success.
 */
void ovstorage_update_connection_attributes(const ovstorage_layer_handle_t *handle,
                                            const char *target,
                                            const char *connection_id,
                                            const ovstorage_attribute_patch_t *patch,
                                            const ovstorage_cancel_token_t *cancel,
                                            ovstorage_connection_callback_t on_complete,
                                            void *user_data);

/**
 * Update one runtime setting on a named Layer instance in a built Stack.
 * `target` is the instance name supplied to `ovstorage_add_layer_to_stack`, not
 * a storage URL. The value is copied before this function returns and may be
 * reused or destroyed immediately afterwards. The callback fires exactly once.
 *
 * The operation is asynchronous and cancellable. A layer that owns the name
 * but does not expose a mutable setting reports `Unsupported`; an unknown
 * instance reports `NotFound`; and an invalid key/value reports
 * `InvalidArgument`.
 *
 * # Safety
 *
 * `handle` must be a live built Layer handle, `target` and `key` must be
 * NUL-terminated UTF-8 strings valid for the duration of the call, and
 * `value` must be a live ConfigValue handle valid for the duration of the
 * call. `on_complete` must be non-NULL.
 */
void ovstorage_update_layer_config(const ovstorage_layer_handle_t *handle,
                                   const char *target,
                                   const char *key,
                                   const ovstorage_config_value_t *value,
                                   const ovstorage_cancel_token_t *cancel,
                                   ovstorage_status_callback_t on_complete,
                                   void *user_data);

/**
 * Which connection's token to read or watch. Name a connection with both
 * `owning_target` and `connection_id`, or a realm with `realm` alone; a
 * `realm` beside a connection must be that connection's realm. Realms
 * compare in their normalized spelling: the kind (`discovery`, `nucleus`,
 * `oidc`) and host lower-cased, a default port, user info, query and
 * fragment dropped, and the path ending in `/`. Strings are borrowed for the
 * call. `struct_size` must be `sizeof(ovstorage_token_selector_t)` or a later
 * size; fields it does not cover read as NULL.
 */
typedef struct OvStorage_TokenSelector {
  size_t struct_size;
  const char *owning_target;
  const char *connection_id;
  const char *realm;
} ovstorage_token_selector_t;

/**
 * A connection's current access token, borrowed for the callback that
 * delivers it. The library zeroes `access_token` after the callback returns;
 * copy what you keep and never log it. `expires_at_unix_nanos` is 0 when the
 * token does not expire. `generation` is the connection's token generation,
 * as `ovstorage_auth_event_t::as.token_changed.generation` reports it.
 */
typedef struct OvStorage_AccessToken {
  size_t struct_size;
  const char *realm; /* NULL when the connection names none. */
  const char *owning_target;
  const char *connection_id;
  const char *access_token;
  uint64_t expires_at_unix_nanos;
  uint64_t generation;
} ovstorage_access_token_t;

/**
 * Delivers `ovstorage_get_access_token`'s answer. On `OVSTORAGE_STATUS_OK`, `token`
 * is non-NULL and `error` NULL; otherwise `token` is NULL and `error`
 * describes the failure. Both are borrowed for the call.
 */
typedef void (*ovstorage_access_token_callback_t)(ovstorage_status_t status,
                                                  const ovstorage_access_token_t *token,
                                                  const ovstorage_error_t *error,
                                                  void *user_data);

/**
 * Read the access token the selected connection of `handle` holds.
 *
 * By connection, asks the owning Layer through the plugin ABI's
 * `current_access_token` slot. By realm, lists the stack's connections and
 * picks the one whose realm normalizes to the selector's. The owning plugin
 * refreshes a token inside its skew first. Never returns refresh material and
 * never starts a sign-in. The callback fires exactly once:
 *
 * - `OVSTORAGE_STATUS_OK` — `token` carries the access token.
 * - `OVSTORAGE_STATUS_PERMISSION_DENIED` with code name `"AuthRequired"` — the
 *   connection is parked awaiting sign-in.
 * - `OVSTORAGE_STATUS_UNSUPPORTED` — its credential is not an access token
 *   (static keys, IAM, anonymous access).
 * - `OVSTORAGE_STATUS_NOT_FOUND` — no such connection, or no connection
 *   serves the realm.
 * - `OVSTORAGE_STATUS_CONFLICT` with code name `"AmbiguousRealm"` — several
 *   connections serve the realm.
 * - `OVSTORAGE_STATUS_INVALID_ARGUMENT` — `authority` is not the handle this
 *   copy minted, or the selector names neither a complete connection nor a
 *   well-formed realm.
 *
 * # Safety
 *
 * `authority` must be the handle `ovstorage_initialize_auth_substrate_with_authority`
 * returned, or NULL;
 * `handle` a live built Layer handle; `selector` a valid
 * `ovstorage_token_selector_t*` whose strings are NUL-terminated UTF-8 valid for
 * the call; `cancel` NULL or a live token. `on_complete` must be non-NULL
 * (NULL discards the request).
 */
void ovstorage_get_access_token(const ovstorage_credential_authority_t *authority,
                                const ovstorage_layer_handle_t *handle,
                                const ovstorage_token_selector_t *selector,
                                const ovstorage_cancel_token_t *cancel,
                                ovstorage_access_token_callback_t on_complete,
                                void *user_data);

/**
 * Watch token changes of `handle`'s connections that match `selector`
 * (NULL: every connection). Each change fires `on_complete` with an owned
 * `OVSTORAGE_AUTH_EVENT_KIND_TOKEN_CHANGED` event (free it with
 * `ovstorage_destroy_auth_event`); events carry no token bytes and arrive in
 * per-connection generation order, on a runtime thread, never inside the
 * plugin call that reported them. A watcher may call `ovstorage_get_access_token`
 * from its callback.
 *
 * The watch runs until `cancel` fires or the handle is destroyed; it then
 * fires once more with `done == true` and an `OVSTORAGE_STATUS_CANCELLED`
 * error. A failure to start fires once with `done == true` and that error.
 * A removed connection keeps its realm on the revocation that follows.
 *
 * # Safety
 *
 * As `ovstorage_get_access_token`; `selector` may be NULL and is copied. `cancel`
 * may be destroyed after the call (it is cloned). `user_data` must stay
 * valid until the final `done == true` fire.
 */
void ovstorage_watch_tokens(const ovstorage_credential_authority_t *authority,
                            const ovstorage_layer_handle_t *handle,
                            const ovstorage_token_selector_t *selector,
                            const ovstorage_cancel_token_t *cancel,
                            ovstorage_auth_event_callback_t on_complete,
                            void *user_data);

/**
 * # Safety
 *
 * `event` must be NULL (a no-op) or a pointer from
 * `ovstorage_authenticate_connection` callback not yet destroyed. It is
 * freed here and must not be used afterwards.
 */
void ovstorage_destroy_auth_event(ovstorage_auth_event_t *event);

/**
 * Take ownership of a `Succeeded` event's credentials, so they outlive the
 * event -- to push via `ovstorage_update_connection_credentials` or persist
 * them elsewhere. Returns NULL, and takes nothing, if `event` is NULL,
 * `event->kind` is not `OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED`, the plugin
 * reported no credentials, or this has already been called on this event.
 * Safe to call at most once per event; the second call answers NULL.
 *
 * # Safety
 *
 * `event` must be NULL or a valid, not-yet-destroyed `ovstorage_auth_event_t*`.
 * The returned pointer, when non-NULL, is owned by the caller and freed
 * exactly once with `ovstorage_destroy_secret_bundle` -- or consumed by
 * `ovstorage_update_connection_credentials`, which takes the same kind of
 * ownership.
 */
ovstorage_secret_bundle_t *ovstorage_take_succeeded_credentials(
    ovstorage_auth_event_t *event);

/**
 * Drive the authentication flow for the connection `connection_id` owned
 * by the Layer named `target`. The layer returns a stream of `AuthEvent`s;
 * this thunk drains it on the process-global runtime and fires the
 * multi-fire `on_complete` once per event, with a final `done=true` fire
 * carrying a null event. If the stream ends normally and its last event was
 * `Failed`, the final fire carries that event's code, code_name and message
 * in a non-null error; if its last event was `Cancelled`, it carries
 * `OVSTORAGE_STATUS_CANCELLED`. Stream errors, cancellation and
 * event-conversion failures take precedence over the last event. A null
 * final error alone does not confirm sign-in: empty streams and streams
 * ending with `Progress`, `DeviceCode` or `OpenBrowser` also complete without
 * an error, even if an earlier event was `Failed`. Confirm sign-in from a
 * last event of `Succeeded` and a null final error. Cancellation is polled
 * between events.
 *
 * # Safety
 *
 * `handle` must be NULL or a valid `*const LayerHandle`. `target` and
 * `connection_id` must be NUL-terminated UTF-8 C-strings (copied before
 * spawning). `cancel` must be NULL or a valid `*const CancelToken`; it may
 * be destroyed after this call returns (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op
 * — the request is discarded); it fires once per event and a final time on
 * completion. `user_data` is an opaque context pointer passed to the
 * callback unchanged for every fire; only the pointer is copied, so it
 * must remain valid until the FINAL completion fire, not merely until this
 * call returns. Each fired `*mut AuthEvent` is owned by the callback
 * (freed with `ovstorage_destroy_auth_event`).
 */
void ovstorage_authenticate_connection(const ovstorage_layer_handle_t *handle,
                                       const char *target,
                                       const char *connection_id,
                                       ovstorage_interactive_auth_capability_t capability,
                                       bool auto_open_browser,
                                       const ovstorage_cancel_token_t *cancel,
                                       ovstorage_auth_event_callback_t on_complete,
                                       void *user_data);

/**
 * Destroy an independently owned `RootInfo` snapshot. Null pointers are safe
 * and do nothing.
 *
 * # Safety
 *
 * `info` must be NULL or an independently owned `RootInfo`; do not pass an
 * item borrowed from a list.
 */
void ovstorage_destroy_root_info(ovstorage_root_info_t *info);

/**
 * Destroy an owned `RootInfoList` snapshot. Null pointers are safe and do
 * nothing.
 *
 * # Safety
 *
 * `list` must be NULL or a valid `*mut RootInfoList` from
 * `ovstorage_list_address_roots`. Its inline items are borrowed and must not
 * be individually destroyed.
 */
void ovstorage_destroy_root_info_list(ovstorage_root_info_list_t *list);

/**
 * Return the authoritative address-root metadata for one resolved address.
 *
 * The built Stack delegates this query through its configured Layer graph and
 * returns the root selected for the address. Plugin-backed Layers parse and
 * canonicalize absolute URLs at the plugin ABI boundary; native C Layers
 * define their own accepted address spelling and routing semantics. Clients
 * must use this operation when a decision depends on the route for a specific
 * address; matching a `list_address_roots` snapshot as raw string prefixes is
 * not equivalent.
 *
 * Plugin-backed Layers require `address` to be an absolute URL with an
 * authority. A syntactically invalid address completes with
 * `OVSTORAGE_STATUS_INVALID_ARGUMENT`, and an address with no configured owner
 * completes with `OVSTORAGE_STATUS_NO_ROUTE`. Implementations may also report
 * `OVSTORAGE_STATUS_UNSUPPORTED`; cancellation completes with
 * `OVSTORAGE_STATUS_CANCELLED`. A routing answer may invoke `on_complete`
 * before this function returns, on the calling thread: a Layer that answers
 * from its cached in-memory routes does so for remote roots and roots with
 * services as well as local ones. The file backend may check the kernel path
 * cache inline; filesystem I/O and queries that need the async path complete
 * on another thread.
 *
 * Because a completion may run on the calling thread, a callback that issues
 * the next lookup from inside `on_complete` recurses there, one set of stack
 * frames per lookup, and a long chain can overflow the stack. A caller that
 * chains lookups must issue the next one after the callback returns (from a
 * loop or a work queue), not from inside the callback.
 *
 * # Safety
 *
 * `handle` must be NULL or a valid `*const ovstorage_layer_handle_t` from
 * `ovstorage_build_stack_sync`; NULL completes with `InvalidArgument`. `address`
 * must be NULL or a NUL-terminated UTF-8 C-string (copied before spawning);
 * NULL or non-UTF-8 completes with `InvalidArgument`. Further address syntax
 * is validated by the configured Layer. `cancel` must be NULL or a valid
 * `*const ovstorage_cancel_token_t`; it may be destroyed after this call returns
 * (the token is cloned internally).
 * `on_complete` must be a valid callback function or NULL (NULL is a no-op).
 * `user_data` is an opaque context pointer passed to the callback and must
 * remain valid until `on_complete` fires exactly once. The callback receives
 * ownership of the returned `ovstorage_root_info_t*` on success and must free it
 * with `ovstorage_destroy_root_info`, or receives NULL on error.
 * The callback must not destroy `handle` synchronously.
 */
void ovstorage_get_root_info(const ovstorage_layer_handle_t *handle,
                             const char *address,
                             const ovstorage_cancel_token_t *cancel,
                             ovstorage_root_info_callback_t on_complete,
                             void *user_data);

/**
 * List the address roots the built Stack root currently exposes.
 *
 * Snapshot-only: the optional `Layer` update stream is dropped end-to-end
 * in the v2 freeze slice, so this delivers the point-in-time snapshot and
 * no live updates. Cancelling `cancel` aborts the in-flight discovery and
 * completes with `OVSTORAGE_STATUS_CANCELLED`.
 *
 * # Safety
 *
 * `handle` must be a live `ovstorage_layer_handle_t*` from
 * `ovstorage_build_stack_sync`. `cancel` must be NULL or a valid
 * `*const ovstorage_cancel_token_t`; it may be destroyed after this call
 * returns (the token is cloned internally). `on_complete` must be a valid
 * callback function or NULL (NULL is a no-op). `user_data` is an opaque
 * context pointer passed to the callback; it must remain valid until
 * `on_complete` fires exactly once. The callback receives ownership of the
 * returned `RootInfoList*` on success and must free it with
 * `ovstorage_destroy_root_info_list`, or receives NULL on error.
 */
void ovstorage_list_address_roots(const ovstorage_layer_handle_t *handle,
                                  const ovstorage_cancel_token_t *cancel,
                                  ovstorage_root_info_list_callback_t on_complete,
                                  void *user_data);

/**
 * Mint one owned `OvStoragePlugin_LayerHandle` over the root Layer of a
 * built `handle`, writing it into `*out_handle`. This is the produce side
 * of the cross-language live handoff: the minted handle has the exact
 * `{state, vtable}` shape every plugin factory returns, and it can be
 * driven directly through its vtable slots or handed to
 * `ovstorage_import_handle` in any runtime copy in this process.
 *
 * Ownership and lifetime:
 * - Each call retains the shared root Layer and its plugin registrations
 *   and mints exactly **one** owned handle. The Layer vtable has no clone
 *   slot, so handles are move-only; for multiple consumers, call this once
 *   per consumer.
 * - The minted handle must be disposed exactly once — either by
 *   `ovstorage_import_handle` (which consumes it) or by invoking its
 *   `vtable->drop(state)` slot exactly once. Dropping it twice, or reading
 *   `state` after drop, is undefined behavior.
 * - The shared root retains the stack's plugin factories. The producer may
 *   destroy its Layer handle, registry, and plugin objects while exports
 *   or imports remain alive. The last root reference drops the inner Layer
 *   before releasing those factories and their plugin registrations.
 * - The producer's runtime copy must stay mapped while any export or
 *   import lives. A copy that has initialized a Rust plugin image must stay
 *   mapped until the process exits: the image retains a pointer to that
 *   copy's callback table after every plugin object is destroyed, and later
 *   loads compare against it. Other plugins require the initializing copy
 *   to stay mapped while they can call its callbacks. Retaining plugin
 *   registrations does not pin the runtime's code mapping.
 *
 * Returns `OVSTORAGE_STATUS_OK` on success. `handle` or `out_handle` NULL
 * yields `InvalidArgument` and writes nothing; the built stack is
 * unaffected. `error` receives the message on failure (may be NULL).
 *
 * # Safety
 *
 * `handle` must be a live `ovstorage_layer_handle_t*` from
 * `ovstorage_build_stack_sync`; `out_handle` must point at writable storage for
 * one `OvStoragePlugin_LayerHandle`; `error` must be NULL or a valid
 * `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_export_handle(const ovstorage_layer_handle_t *handle,
                                           OvStoragePlugin_LayerHandle *out_handle,
                                           ovstorage_error_t *out_error);

/**
 * Take ownership of an `OvStoragePlugin_LayerHandle` and re-seat it as a
 * driveable `ovstorage_layer_handle_t*`, written into `*out_handle`. This is
 * the consume side of the cross-language live handoff.
 *
 * The handle is validated against the ABI handshake and wrapped in a
 * forwarding proxy that drives the producer's vtable slot-by-slot. The
 * imported root dispatches on the same process-global runtime a built Stack
 * uses.
 * An import of a C runtime export keeps the producer's root and plugin
 * registrations alive even after its Layer handle, registry, and plugin
 * objects are destroyed. The producer's runtime copy must stay mapped
 * until every import is destroyed. A copy that has initialized a Rust
 * plugin image must stay mapped until the process exits, even after every
 * plugin object is destroyed: the image retains a pointer to that copy's
 * callback table for later initialization calls. Other plugins require the
 * initializing copy to stay mapped while they can call its callbacks.
 *
 * Ownership transfer and failure disposal (normative):
 * - On success the handle is consumed; the resulting
 *   `ovstorage_layer_handle_t*` is freed with `ovstorage_destroy_layer_handle`
 *   like any built root, and dropping it releases the owned producer handle.
 * - `vtable->abi_version` not supported by this build →
 *   `OVSTORAGE_STATUS_INCOMPATIBLE_TYPE`, and the handle **is consumed**
 *   (dropped via its `drop` slot, which immediately follows the stable
 *   `{struct_size, abi_version}` vtable header).
 * - NULL `state`/`vtable` → `InvalidArgument`; undersized `vtable`
 *   `struct_size` → `IncompatibleType`. In both cases the handle carries no
 *   trustworthy `drop` slot, so it is **not** disposed and the caller
 *   retains whatever it passed.
 * - `out_handle` NULL → `InvalidArgument` before the handle is touched; the
 *   caller retains it.
 *
 * # Raw-vtable consumption (driving the handle without importing it)
 *
 * A caller may skip `ovstorage_import_handle` and drive an
 * `OvStoragePlugin_LayerHandle` directly through the vtable declared in
 * `ovstorage_plugin.h` (`OvStoragePlugin_LayerVTableV1`). The contract:
 * - **Callback shape.** Object/connection ops are asynchronous and take an
 *   `on_complete(status, result, error, user_data)` callback that fires
 *   exactly once, possibly on a producer runtime thread. `status == 0`
 *   (`FFI_STATUS_OK`) is success; otherwise `error` is non-NULL. Identity
 *   slots (`name`, `descriptor`, `owned_targets`) are synchronous and write
 *   their owned output into an out-param.
 * - **Result/error reclaim.** On the completion callback, ownership of the
 *   non-NULL `result` and `error` transfers to the receiver, which must
 *   free each through the matching plugin free fn (or `ovc_abi_free` under
 *   the shared allocator contract). Every `const *` input to a slot
 *   transfers to the producer at the call and must be consumed
 *   synchronously — do not hold an input pointer across the async boundary.
 * - **Drop obligations.** The handle owns `state`; invoke `vtable->drop(
 *   state)` exactly once when done, after every in-flight op has completed.
 *   Never drive a slot after drop.
 * - **Thread contract.** Slots may be invoked concurrently from multiple
 *   threads (the host itself dispatches I/O from a worker pool); `drop` is
 *   exclusive-after-drain. The producer runtime must stay alive for the
 *   life of the handle.
 * - **Derived handles.** A handle a completed op hands back -- a body, a
 *   change stream, an auth-event stream, a root or connection update stream
 *   -- is owned by the HOST and may outlive the Layer that produced it. The
 *   host routinely drops its Layer reference and keeps pulling such a
 *   stream. `drop(state)` therefore relinquishes the handle's owned
 *   reference and may free layer state, but it must not invalidate any live
 *   derived handle: each one must be self-contained, or own all producer
 *   state it needs -- normally through a counted reference. The producer
 *   runtime must outlive every live derived handle too, not just the handle
 *   that produced them.
 *
 * # Safety
 *
 * Trusted like a plugin load (cf. `ovstorage_load_plugin`): `handle` must
 * be a live Layer-ABI `{state, vtable}` pair whose producer runtime outlives
 * every use of the imported layer. A C runtime export pins its root Layer
 * and plugin registrations, so its producer's Layer handle, registry, and
 * plugin objects may be destroyed, but the producer's runtime copy must
 * still outlive every import. Ownership must genuinely transfer to this
 * call (it must not be driven or dropped elsewhere afterwards).
 * `out_handle` must point at writable storage for one
 * `ovstorage_layer_handle_t*`; `error` must be NULL or a valid
 * `ovstorage_error_t*`.
 */
ovstorage_status_t ovstorage_import_handle(OvStoragePlugin_LayerHandle handle,
                                           ovstorage_layer_handle_t **out_handle,
                                           ovstorage_error_t *out_error);

/* Source compatibility for the 0.5 series. The original spellings remain
 * supported throughout 0.5.x. No removal is scheduled. Prefer the names
 * above for new code. Define OVSTORAGE_NO_ORIGINAL_NAMES before the first
 * ovstorage include to omit the typedefs and macros below. Struct and enum
 * tags remain unchanged for forward declarations and C++ linkage.
 *
 * Object-like macros preserve enum types and function addresses, but also
 * expand in unrelated identifiers such as member names. They do not create
 * linker symbols or rewrite stringified names. Look up the new symbols when
 * loading functions by name.
 */
#ifndef OVSTORAGE_NO_ORIGINAL_NAMES
typedef ovstorage_status_t OvStorage_Status;
typedef ovstorage_object_kind_t OvStorage_ObjectKind;
typedef ovstorage_etag_strength_t OvStorage_EtagStrength;
typedef ovstorage_config_value_kind_t OvStorage_ConfigValueKind;
typedef ovstorage_version_list_order_t OvStorage_VersionListOrder;
typedef ovstorage_connection_source_kind_t OvStorage_ConnectionSourceKind;
typedef ovstorage_config_layer_t OvStorage_ConfigLayer;
typedef ovstorage_connection_auth_state_kind_t OvStorage_ConnectionAuthStateKind;
typedef ovstorage_auth_reason_t OvStorage_AuthReason;
typedef ovstorage_range_read_strategy_t OvStorage_RangeReadStrategy;
typedef ovstorage_transport_security_t OvStorage_TransportSecurity;
typedef ovstorage_service_source_t OvStorage_ServiceSource;
typedef ovstorage_auth_event_kind_t OvStorage_AuthEventKind;
typedef ovstorage_token_change_reason_t OvStorage_TokenChangeReason;
typedef ovstorage_change_kind_t OvStorage_ChangeKind;
typedef ovstorage_backend_change_event_kind_t OvStorage_BackendChangeEventKind;
typedef ovstorage_connection_change_kind_t OvStorage_ConnectionChangeKind;
typedef ovstorage_interactive_auth_capability_t OvStorage_InteractiveAuthCapability;
typedef ovstorage_address_visibility_t OvStorage_AddressVisibility;
typedef ovstorage_route_source_kind_t OvStorage_RouteSourceKind;
typedef ovstorage_alias_source_kind_t OvStorage_AliasSourceKind;
typedef ovstorage_alias_state_kind_t OvStorage_AliasStateKind;
typedef ovstorage_auth_event_t OvStorage_AuthEvent;
typedef ovstorage_credential_authority_t OvStorage_CredentialAuthority;
typedef ovstorage_cancel_token_t OvStorage_CancelToken;
typedef ovstorage_config_value_t OvStorage_ConfigValue;
typedef ovstorage_connection_t OvStorage_Connection;
typedef ovstorage_connection_list_t OvStorage_ConnectionList;
typedef ovstorage_connection_request_t OvStorage_ConnectionRequest;
typedef ovstorage_info_t OvStorage_Info;
typedef ovstorage_kind_descriptor_list_t OvStorage_KindDescriptorList;
typedef ovstorage_layer_handle_t OvStorage_LayerHandle;
typedef ovstorage_local_delegate_t OvStorage_LocalDelegate;
typedef ovstorage_plugin_t OvStorage_Plugin;
typedef ovstorage_registry_t OvStorage_Registry;
typedef ovstorage_root_info_t OvStorage_RootInfo;
typedef ovstorage_root_info_list_t OvStorage_RootInfoList;
typedef ovstorage_secret_bundle_t OvStorage_SecretBundle;
typedef ovstorage_secret_value_t OvStorage_SecretValue;
typedef ovstorage_stack_t OvStorage_Stack;
typedef ovstorage_stack_config_t OvStorage_StackConfig;
typedef ovstorage_update_metadata_options_t OvStorage_UpdateMetadataOptions;
typedef ovstorage_error_t OvStorage_Error;
typedef ovstorage_init_auth_substrate_options_t OvStorage_InitAuthSubstrateOptions;
typedef ovstorage_plugin_log_level_t OvStorage_PluginLogLevel;
typedef ovstorage_plugin_log_sink_t OvStorage_PluginLogSink;
typedef ovstorage_plugin_log_options_t OvStorage_PluginLogOptions;
typedef ovstorage_plugin_metrics_sink_t OvStorage_PluginMetricsSink;
typedef ovstorage_plugin_metrics_options_t OvStorage_PluginMetricsOptions;
typedef ovstorage_access_ops_t OvStorage_AccessOps;
typedef ovstorage_access_decision_t OvStorage_AccessDecision;
typedef ovstorage_bytes_t OvStorage_Bytes;
typedef ovstorage_info_fields_t OvStorage_InfoFields;
typedef ovstorage_stat_options_t OvStorage_StatOptions;
typedef ovstorage_info_callback_t OvStorage_InfoCallback;
typedef ovstorage_read_options_t OvStorage_ReadOptions;
typedef ovstorage_read_bytes_callback_t OvStorage_ReadBytesCallback;
typedef ovstorage_read_stream_callback_t OvStorage_ReadStreamCallback;
typedef ovstorage_read_into_callback_t OvStorage_ReadIntoCallback;
typedef ovstorage_read_local_file_callback_t OvStorage_ReadLocalFileCallback;
typedef ovstorage_write_options_t OvStorage_WriteOptions;
typedef ovstorage_write_stream_step_t OvStorage_WriteStreamStep;
typedef ovstorage_redirect_body_source_kind_t OvStorage_RedirectBodySourceKind;
typedef ovstorage_redirect_credential_t OvStorage_RedirectCredential;
typedef ovstorage_header_t OvStorage_Header;
typedef ovstorage_write_redirect_t OvStorage_WriteRedirect;
typedef ovstorage_write_redirect_batch_t OvStorage_WriteRedirectBatch;
typedef ovstorage_redirect_result_t OvStorage_RedirectResult;
typedef ovstorage_redirect_result_batch_t OvStorage_RedirectResultBatch;
typedef ovstorage_write_redirect_callback_t OvStorage_WriteRedirectCallback;
typedef ovstorage_write_step_callback_t OvStorage_WriteStepCallback;
typedef ovstorage_write_stream_next_t OvStorage_WriteStreamNext;
typedef ovstorage_write_stream_drop_t OvStorage_WriteStreamDrop;
typedef ovstorage_write_stream_t OvStorage_WriteStream;
typedef ovstorage_attribute_patch_t OvStorage_AttributePatch;
typedef ovstorage_status_callback_t OvStorage_StatusCallback;
typedef ovstorage_list_options_t OvStorage_ListOptions;
typedef ovstorage_list_entry_callback_t OvStorage_ListEntryCallback;
typedef ovstorage_watch_directory_options_t OvStorage_WatchDirectoryOptions;
typedef ovstorage_backend_change_event_t OvStorage_BackendChangeEvent;
typedef ovstorage_watch_directory_callback_t OvStorage_WatchDirectoryCallback;
typedef ovstorage_check_access_callback_t OvStorage_CheckAccessCallback;
typedef ovstorage_stack_build_options_t OvStorage_StackBuildOptions;
typedef ovstorage_stack_build_callback_t OvStorage_StackBuildCallback;
typedef ovstorage_change_kind_set_t OvStorage_ChangeKindSet;
typedef ovstorage_capabilities_t OvStorage_Capabilities;
typedef ovstorage_metadata_entry_t OvStorage_MetadataEntry;
typedef ovstorage_checksum_entry_t OvStorage_ChecksumEntry;
typedef ovstorage_connection_change_event_t OvStorage_ConnectionChangeEvent;
typedef ovstorage_service_entry_t OvStorage_ServiceEntry;
typedef ovstorage_connection_callback_t OvStorage_ConnectionCallback;
typedef ovstorage_connection_list_callback_t OvStorage_ConnectionListCallback;
typedef ovstorage_connection_change_callback_t OvStorage_ConnectionChangeCallback;
typedef ovstorage_auth_event_callback_t OvStorage_AuthEventCallback;
typedef ovstorage_root_info_list_callback_t OvStorage_RootInfoListCallback;
typedef ovstorage_root_info_callback_t OvStorage_RootInfoCallback;
typedef ovstorage_copy_options_t OvStorage_CopyOptions;
typedef ovstorage_token_selector_t OvStorage_TokenSelector;
typedef ovstorage_access_token_t OvStorage_AccessToken;
typedef ovstorage_access_token_callback_t OvStorage_AccessTokenCallback;

#define OvStorage_Status_Ok OVSTORAGE_STATUS_OK
#define OvStorage_Status_NotFound OVSTORAGE_STATUS_NOT_FOUND
#define OvStorage_Status_AlreadyExists OVSTORAGE_STATUS_ALREADY_EXISTS
#define OvStorage_Status_PermissionDenied OVSTORAGE_STATUS_PERMISSION_DENIED
#define OvStorage_Status_PreconditionFailed OVSTORAGE_STATUS_PRECONDITION_FAILED
#define OvStorage_Status_Conflict OVSTORAGE_STATUS_CONFLICT
#define OvStorage_Status_DirectoryNotEmpty OVSTORAGE_STATUS_DIRECTORY_NOT_EMPTY
#define OvStorage_Status_Unsupported OVSTORAGE_STATUS_UNSUPPORTED
#define OvStorage_Status_InvalidArgument OVSTORAGE_STATUS_INVALID_ARGUMENT
#define OvStorage_Status_ObjectModified OVSTORAGE_STATUS_OBJECT_MODIFIED
#define OvStorage_Status_NoRoute OVSTORAGE_STATUS_NO_ROUTE
#define OvStorage_Status_Transient OVSTORAGE_STATUS_TRANSIENT
#define OvStorage_Status_Cancelled OVSTORAGE_STATUS_CANCELLED
#define OvStorage_Status_IncompatibleType OVSTORAGE_STATUS_INCOMPATIBLE_TYPE
#define OvStorage_Status_ResourceExhausted OVSTORAGE_STATUS_RESOURCE_EXHAUSTED
#define OvStorage_Status_PartialCompletion OVSTORAGE_STATUS_PARTIAL_COMPLETION
#define OvStorage_Status_PluginRejected OVSTORAGE_STATUS_PLUGIN_REJECTED
#define OvStorage_Status_ReadCapExceeded OVSTORAGE_STATUS_READ_CAP_EXCEEDED
#define OvStorage_Status_AlreadyInitialized OVSTORAGE_STATUS_ALREADY_INITIALIZED
#define OvStorage_Status_Internal OVSTORAGE_STATUS_INTERNAL
#define OvStorage_ObjectKind_File OVSTORAGE_OBJECT_KIND_FILE
#define OvStorage_ObjectKind_Directory OVSTORAGE_OBJECT_KIND_DIRECTORY
#define OvStorage_ObjectKind_DirectoryMarker OVSTORAGE_OBJECT_KIND_DIRECTORY_MARKER
#define OvStorage_ObjectKind_DirectoryInferred OVSTORAGE_OBJECT_KIND_DIRECTORY_INFERRED
#define OvStorage_ConfigValueKind_String OVSTORAGE_CONFIG_VALUE_KIND_STRING
#define OvStorage_ConfigValueKind_Int OVSTORAGE_CONFIG_VALUE_KIND_INT
#define OvStorage_ConfigValueKind_Bool OVSTORAGE_CONFIG_VALUE_KIND_BOOL
#define OvStorage_ConfigValueKind_Toml OVSTORAGE_CONFIG_VALUE_KIND_TOML
#define OvStorage_VersionListOrder_Newest OVSTORAGE_VERSION_LIST_ORDER_NEWEST
#define OvStorage_VersionListOrder_Oldest OVSTORAGE_VERSION_LIST_ORDER_OLDEST
#define OvStorage_VersionListOrder_Unordered OVSTORAGE_VERSION_LIST_ORDER_UNORDERED
#define OvStorage_ConnectionSourceKind_Static OVSTORAGE_CONNECTION_SOURCE_KIND_STATIC
#define OvStorage_ConnectionSourceKind_Runtime OVSTORAGE_CONNECTION_SOURCE_KIND_RUNTIME
#define OvStorage_ConnectionSourceKind_BrokerDelivered OVSTORAGE_CONNECTION_SOURCE_KIND_BROKER_DELIVERED
#define OvStorage_ConfigLayer_Programmatic OVSTORAGE_CONFIG_LAYER_PROGRAMMATIC
#define OvStorage_ConfigLayer_Env OVSTORAGE_CONFIG_LAYER_ENV
#define OvStorage_ConfigLayer_Project OVSTORAGE_CONFIG_LAYER_PROJECT
#define OvStorage_ConfigLayer_User OVSTORAGE_CONFIG_LAYER_USER
#define OvStorage_ConfigLayer_Machine OVSTORAGE_CONFIG_LAYER_MACHINE
#define OvStorage_ConnectionAuthStateKind_Authenticated OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AUTHENTICATED
#define OvStorage_ConnectionAuthStateKind_AwaitingAuth OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AWAITING_AUTH
#define OvStorage_ConnectionAuthStateKind_AuthFailed OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AUTH_FAILED
#define OvStorage_ConnectionAuthStateKind_Anonymous OVSTORAGE_CONNECTION_AUTH_STATE_KIND_ANONYMOUS
#define OvStorage_AuthReason_NeverAuthenticated OVSTORAGE_AUTH_REASON_NEVER_AUTHENTICATED
#define OvStorage_AuthReason_RefreshTokenExpired OVSTORAGE_AUTH_REASON_REFRESH_TOKEN_EXPIRED
#define OvStorage_AuthReason_RefreshTokenRevoked OVSTORAGE_AUTH_REASON_REFRESH_TOKEN_REVOKED
#define OvStorage_AuthReason_CredentialsRotated OVSTORAGE_AUTH_REASON_CREDENTIALS_ROTATED
#define OvStorage_AuthReason_ManuallyRequested OVSTORAGE_AUTH_REASON_MANUALLY_REQUESTED
#define OvStorage_AuthReason_BackendUnreachable OVSTORAGE_AUTH_REASON_BACKEND_UNREACHABLE
#define OvStorage_AuthReason_Unknown OVSTORAGE_AUTH_REASON_UNKNOWN
#define OvStorage_RangeReadStrategy_Native OVSTORAGE_RANGE_READ_STRATEGY_NATIVE
#define OvStorage_RangeReadStrategy_CachedReadThrough OVSTORAGE_RANGE_READ_STRATEGY_CACHED_READ_THROUGH
#define OvStorage_RangeReadStrategy_MaterializeOnly OVSTORAGE_RANGE_READ_STRATEGY_MATERIALIZE_ONLY
#define OvStorage_RangeReadStrategy_Unsupported OVSTORAGE_RANGE_READ_STRATEGY_UNSUPPORTED
#define OvStorage_TransportSecurity_Default OVSTORAGE_TRANSPORT_SECURITY_DEFAULT
#define OvStorage_TransportSecurity_Required OVSTORAGE_TRANSPORT_SECURITY_REQUIRED
#define OvStorage_TransportSecurity_Plaintext OVSTORAGE_TRANSPORT_SECURITY_PLAINTEXT
#define OvStorage_ServiceSource_Discovered OVSTORAGE_SERVICE_SOURCE_DISCOVERED
#define OvStorage_ServiceSource_Declared OVSTORAGE_SERVICE_SOURCE_DECLARED
#define OvStorage_AuthEventKind_OpenBrowser OVSTORAGE_AUTH_EVENT_KIND_OPEN_BROWSER
#define OvStorage_AuthEventKind_DeviceCode OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE
#define OvStorage_AuthEventKind_Progress OVSTORAGE_AUTH_EVENT_KIND_PROGRESS
#define OvStorage_AuthEventKind_Succeeded OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED
#define OvStorage_AuthEventKind_Failed OVSTORAGE_AUTH_EVENT_KIND_FAILED
#define OvStorage_AuthEventKind_Cancelled OVSTORAGE_AUTH_EVENT_KIND_CANCELLED
#define OvStorage_AuthEventKind_TokenChanged OVSTORAGE_AUTH_EVENT_KIND_TOKEN_CHANGED
#define OvStorage_TokenChangeReason_Rotated OVSTORAGE_TOKEN_CHANGE_REASON_ROTATED
#define OvStorage_TokenChangeReason_Revoked OVSTORAGE_TOKEN_CHANGE_REASON_REVOKED
#define OvStorage_ChangeKind_Created OVSTORAGE_CHANGE_KIND_CREATED
#define OvStorage_ChangeKind_Modified OVSTORAGE_CHANGE_KIND_MODIFIED
#define OvStorage_ChangeKind_Deleted OVSTORAGE_CHANGE_KIND_DELETED
#define OvStorage_ChangeKind_MetadataChanged OVSTORAGE_CHANGE_KIND_METADATA_CHANGED
#define OvStorage_BackendChangeEventKind_Object OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OBJECT
#define OvStorage_BackendChangeEventKind_Lapsed OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_LAPSED
#define OvStorage_BackendChangeEventKind_Opened OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_OPENED
#define OvStorage_ConnectionChangeKind_Snapshot OVSTORAGE_CONNECTION_CHANGE_KIND_SNAPSHOT
#define OvStorage_ConnectionChangeKind_Added OVSTORAGE_CONNECTION_CHANGE_KIND_ADDED
#define OvStorage_ConnectionChangeKind_Updated OVSTORAGE_CONNECTION_CHANGE_KIND_UPDATED
#define OvStorage_ConnectionChangeKind_Removed OVSTORAGE_CONNECTION_CHANGE_KIND_REMOVED
#define OvStorage_InteractiveAuthCapability_None OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_NONE
#define OvStorage_InteractiveAuthCapability_Headless OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_HEADLESS
#define OvStorage_InteractiveAuthCapability_Browser OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_BROWSER
#define OvStorage_AddressVisibility_Visible OVSTORAGE_ADDRESS_VISIBILITY_VISIBLE
#define OvStorage_AddressVisibility_Hidden OVSTORAGE_ADDRESS_VISIBILITY_HIDDEN
#define OvStorage_AddressVisibility_Suppressed OVSTORAGE_ADDRESS_VISIBILITY_SUPPRESSED
#define OvStorage_RouteSourceKind_Static OVSTORAGE_ROUTE_SOURCE_KIND_STATIC
#define OvStorage_RouteSourceKind_ConnectionContributed OVSTORAGE_ROUTE_SOURCE_KIND_CONNECTION_CONTRIBUTED
#define OvStorage_RouteSourceKind_BrokerDelivered OVSTORAGE_ROUTE_SOURCE_KIND_BROKER_DELIVERED
#define OvStorage_RouteSourceKind_Alias OVSTORAGE_ROUTE_SOURCE_KIND_ALIAS
#define OvStorage_AliasSourceKind_Static OVSTORAGE_ALIAS_SOURCE_KIND_STATIC
#define OvStorage_AliasSourceKind_Runtime OVSTORAGE_ALIAS_SOURCE_KIND_RUNTIME
#define OvStorage_AliasSourceKind_BrokerDelivered OVSTORAGE_ALIAS_SOURCE_KIND_BROKER_DELIVERED
#define OvStorage_AliasStateKind_Live OVSTORAGE_ALIAS_STATE_KIND_LIVE
#define OvStorage_AliasStateKind_Dangling OVSTORAGE_ALIAS_STATE_KIND_DANGLING
#define OvStorage_AliasStateKind_ChainTooLong OVSTORAGE_ALIAS_STATE_KIND_CHAIN_TOO_LONG
#define OvStorage_PluginLogLevel_Trace OVSTORAGE_PLUGIN_LOG_LEVEL_TRACE
#define OvStorage_PluginLogLevel_Debug OVSTORAGE_PLUGIN_LOG_LEVEL_DEBUG
#define OvStorage_PluginLogLevel_Info OVSTORAGE_PLUGIN_LOG_LEVEL_INFO
#define OvStorage_PluginLogLevel_Warn OVSTORAGE_PLUGIN_LOG_LEVEL_WARN
#define OvStorage_PluginLogLevel_Error OVSTORAGE_PLUGIN_LOG_LEVEL_ERROR
#define OvStorage_WriteStreamStep_Chunk OVSTORAGE_WRITE_STREAM_STEP_CHUNK
#define OvStorage_WriteStreamStep_End OVSTORAGE_WRITE_STREAM_STEP_END
#define OvStorage_WriteStreamStep_Error OVSTORAGE_WRITE_STREAM_STEP_ERROR
#define OvStorage_RedirectBodySourceKind_Empty OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_EMPTY
#define OvStorage_RedirectBodySourceKind_UserBytes OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_USER_BYTES
#define OvStorage_RedirectBodySourceKind_Inline OVSTORAGE_REDIRECT_BODY_SOURCE_KIND_INLINE
#define OvStorage_RedirectCredential_Unspecified OVSTORAGE_REDIRECT_CREDENTIAL_UNSPECIFIED
#define OvStorage_RedirectCredential_None OVSTORAGE_REDIRECT_CREDENTIAL_NONE
#define OvStorage_RedirectCredential_Request OVSTORAGE_REDIRECT_CREDENTIAL_REQUEST
#define OvStorage_RedirectCredential_Connection OVSTORAGE_REDIRECT_CREDENTIAL_CONNECTION

#define ovstorage_error_clear ovstorage_clear_error
#define ovstorage_error_message ovstorage_get_error_message
#define ovstorage_error_code_name ovstorage_get_error_code_name
#define ovstorage_status_is_retryable ovstorage_is_status_retryable
#define ovstorage_version ovstorage_get_version
#define ovstorage_plugin_abi_version ovstorage_get_plugin_abi_version
#define ovstorage_cancel_token_create ovstorage_create_cancel_token
#define ovstorage_cancel_token_destroy ovstorage_destroy_cancel_token
#define ovstorage_cancel_token_cancel ovstorage_request_cancellation
#define ovstorage_cancel_token_is_canceled ovstorage_is_cancellation_requested
#define ovstorage_update_metadata_options_create ovstorage_create_update_metadata_options
#define ovstorage_update_metadata_options_destroy ovstorage_destroy_update_metadata_options
#define ovstorage_update_metadata_options_set ovstorage_set_metadata_option
#define ovstorage_update_metadata_options_remove ovstorage_remove_metadata_option
#define ovstorage_access_decision_clear ovstorage_clear_access_decision
#define ovstorage_bytes_destroy ovstorage_destroy_bytes
#define ovstorage_write_redirect_batch_destroy ovstorage_destroy_write_redirect_batch
#define ovstorage_info_destroy ovstorage_destroy_info
#define ovstorage_info_clone ovstorage_clone_info
#define ovstorage_local_delegate_destroy ovstorage_destroy_local_delegate
#define ovstorage_local_delegate_path ovstorage_get_local_delegate_path
#define ovstorage_local_delegate_is_pinned ovstorage_is_local_delegate_pinned
#define ovstorage_local_delegate_info ovstorage_get_local_delegate_info
#define ovstorage_config_value_create_string ovstorage_create_config_value_from_string
#define ovstorage_config_value_create_int ovstorage_create_config_value_from_int
#define ovstorage_config_value_create_bool ovstorage_create_config_value_from_bool
#define ovstorage_config_value_create_toml ovstorage_create_config_value_from_toml
#define ovstorage_config_value_destroy ovstorage_destroy_config_value
#define ovstorage_config_value_kind ovstorage_get_config_value_kind
#define ovstorage_config_value_as_string ovstorage_get_config_value_as_string
#define ovstorage_config_value_as_int ovstorage_get_config_value_as_int
#define ovstorage_config_value_as_bool ovstorage_get_config_value_as_bool
#define ovstorage_config_value_as_toml ovstorage_get_config_value_as_toml
#define ovstorage_secret_value_create_bytes ovstorage_create_secret_value_from_bytes
#define ovstorage_secret_value_create_file ovstorage_create_secret_value_from_file
#define ovstorage_secret_value_create_oauth_token ovstorage_create_secret_value_from_oauth_token
#define ovstorage_secret_value_create_mtls_cert_pair ovstorage_create_secret_value_from_mtls_cert_pair
#define ovstorage_secret_value_create_system_identity ovstorage_create_secret_value_for_system_identity
#define ovstorage_secret_value_destroy ovstorage_destroy_secret_value
#define ovstorage_connection_request_create ovstorage_create_connection_request
#define ovstorage_connection_request_destroy ovstorage_destroy_connection_request
#define ovstorage_connection_request_set_display_name ovstorage_set_connection_request_display_name
#define ovstorage_connection_request_set_persist ovstorage_set_connection_request_persist
#define ovstorage_connection_request_add_config ovstorage_add_config_to_connection_request
#define ovstorage_connection_request_add_credential ovstorage_add_credential_to_connection_request
#define ovstorage_secret_bundle_create ovstorage_create_secret_bundle
#define ovstorage_secret_bundle_destroy ovstorage_destroy_secret_bundle
#define ovstorage_secret_bundle_add ovstorage_add_secret_to_secret_bundle
#define ovstorage_plugin_destroy ovstorage_destroy_plugin
#define ovstorage_registry_create ovstorage_create_registry
#define ovstorage_registry_destroy ovstorage_destroy_registry
#define ovstorage_registry_add_plugin ovstorage_add_plugin_to_registry
#define ovstorage_kind_descriptor_list_destroy ovstorage_destroy_kind_descriptor_list
#define ovstorage_kind_descriptor_list_len ovstorage_get_kind_descriptor_list_len
#define ovstorage_kind_descriptor_list_item_layer_type ovstorage_get_kind_descriptor_list_item_layer_type
#define ovstorage_kind_descriptor_list_item_kind ovstorage_get_kind_descriptor_list_item_kind
#define ovstorage_kind_descriptor_list_item_display_name ovstorage_get_kind_descriptor_list_item_display_name
#define ovstorage_stack_config_from_toml_str ovstorage_create_stack_config_from_toml_string
#define ovstorage_stack_config_from_toml_path ovstorage_create_stack_config_from_toml_path
#define ovstorage_stack_config_from_default_path ovstorage_create_stack_config_from_default_path
#define ovstorage_stack_config_destroy ovstorage_destroy_stack_config
#define ovstorage_stack_build_from_config ovstorage_build_stack_from_config_sync
#define ovstorage_stack_build_from_config_async ovstorage_build_stack_from_config
#define ovstorage_stack_create ovstorage_create_stack
#define ovstorage_stack_destroy ovstorage_destroy_stack
#define ovstorage_stack_add_layer ovstorage_add_layer_to_stack
#define ovstorage_stack_set_product_info ovstorage_set_stack_product_info
#define ovstorage_stack_set_persistence_id ovstorage_set_stack_persistence_id
#define ovstorage_stack_add_layer_config ovstorage_add_layer_config_to_stack
#define ovstorage_stack_set_root ovstorage_set_stack_root
#define ovstorage_stack_set_inner ovstorage_set_stack_inner
#define ovstorage_stack_set_children ovstorage_set_stack_children
#define ovstorage_stack_add_connection ovstorage_add_connection_to_stack
#define ovstorage_stack_build ovstorage_build_stack_sync
#define ovstorage_stack_build_async ovstorage_build_stack
#define ovstorage_layer_handle_destroy ovstorage_destroy_layer_handle
#define ovstorage_connection_destroy ovstorage_destroy_connection
#define ovstorage_connection_list_destroy ovstorage_destroy_connection_list
#define ovstorage_token_for ovstorage_get_access_token
#define ovstorage_auth_event_destroy ovstorage_destroy_auth_event
#define ovstorage_auth_event_take_succeeded_credentials ovstorage_take_succeeded_credentials
#define ovstorage_root_info_destroy ovstorage_destroy_root_info
#define ovstorage_root_info_list_destroy ovstorage_destroy_root_info_list
#define ovstorage_root_info_for ovstorage_get_root_info
#define ovstorage_init_auth_substrate ovstorage_initialize_auth_substrate
#define ovstorage_init_auth_substrate_with_authority ovstorage_initialize_auth_substrate_with_authority
#endif /* OVSTORAGE_NO_ORIGINAL_NAMES */

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* OVSTORAGE_H */
