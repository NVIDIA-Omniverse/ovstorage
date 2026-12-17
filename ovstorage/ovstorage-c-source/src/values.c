/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Owned value handles and allocation-free value accessors.
 */

#include "internal.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char OVC_OUT_OF_MEMORY[] = "out of memory";

static char *ovc_string_duplicate(const char *value)
{
    size_t length;
    char *copy;

    length = strlen(value);
    if (length == SIZE_MAX) {
        return NULL;
    }
    copy = (char *)malloc(length + 1);
    if (copy != NULL) {
        memcpy(copy, value, length + 1);
    }
    return copy;
}

static bool ovc_string_is_utf8(const char *value)
{
    return value != NULL && ovc_utf8_is_valid(value, strlen(value));
}

static void ovc_error_set(ovstorage_error_t *error,
                          ovstorage_status_t code,
                          const char *message)
{
    if (error == NULL) {
        return;
    }
    ovstorage_clear_error(error);
    error->code = code;
    error->message = ovc_string_duplicate(message);
    error->code_name = ovc_status_code_name(code);
}

static ovstorage_status_t ovc_invalid_argument(ovstorage_error_t *error,
                                             const char *message)
{
    ovc_error_set(error, OVSTORAGE_STATUS_INVALID_ARGUMENT, message);
    return OVSTORAGE_STATUS_INVALID_ARGUMENT;
}

static ovstorage_status_t ovc_allocation_failed(ovstorage_error_t *error)
{
    ovc_error_set(error, OVSTORAGE_STATUS_INTERNAL, OVC_OUT_OF_MEMORY);
    return OVSTORAGE_STATUS_INTERNAL;
}

static void ovc_metadata_destroy(const ovc_metadata_entry *entries,
                                 size_t length)
{
    size_t index;

    if (entries == NULL) {
        return;
    }
    for (index = 0; index < length; ++index) {
        free((void *)entries[index].key);
        free((void *)entries[index].value);
    }
    free((void *)entries);
}

static bool ovc_metadata_clone(const ovc_metadata_entry *source,
                               size_t length,
                               ovc_metadata_entry **out)
{
    ovc_metadata_entry *copy;
    size_t index;

    *out = NULL;
    if (length == 0) {
        return true;
    }
    if (source == NULL || length > SIZE_MAX / sizeof(*copy)) {
        return false;
    }
    copy = (ovc_metadata_entry *)calloc(length, sizeof(*copy));
    if (copy == NULL) {
        return false;
    }
    for (index = 0; index < length; ++index) {
        copy[index].key = ovc_string_duplicate(source[index].key);
        copy[index].value = ovc_string_duplicate(source[index].value);
        if (copy[index].key == NULL || copy[index].value == NULL) {
            ovc_metadata_destroy(copy, length);
            return false;
        }
    }
    *out = copy;
    return true;
}

static bool ovc_set_entries_reserve(ovstorage_update_metadata_options_t *options)
{
    size_t capacity;
    ovc_metadata_entry *entries;

    if (options->set_len < options->set_capacity) {
        return true;
    }
    capacity = options->set_capacity == 0 ? 4 : options->set_capacity * 2;
    if (capacity < options->set_capacity ||
        capacity > SIZE_MAX / sizeof(*entries)) {
        return false;
    }
    entries = (ovc_metadata_entry *)realloc(
        options->set_entries, capacity * sizeof(*entries));
    if (entries == NULL) {
        return false;
    }
    options->set_entries = entries;
    options->set_capacity = capacity;
    return true;
}

static bool ovc_remove_keys_reserve(ovstorage_update_metadata_options_t *options)
{
    size_t capacity;
    char **keys;

    if (options->remove_len < options->remove_capacity) {
        return true;
    }
    capacity = options->remove_capacity == 0 ? 4 : options->remove_capacity * 2;
    if (capacity < options->remove_capacity ||
        capacity > SIZE_MAX / sizeof(*keys)) {
        return false;
    }
    keys = (char **)realloc(options->remove_keys,
                           capacity * sizeof(*keys));
    if (keys == NULL) {
        return false;
    }
    options->remove_keys = keys;
    options->remove_capacity = capacity;
    return true;
}

static const char *ovc_kind_descriptor_field(
    const ovstorage_kind_descriptor_list_t *list,
    size_t index,
    size_t *out_len,
    bool display_name)
{
    const ovc_string_slice *field;

    if (out_len != NULL) {
        *out_len = 0;
    }
    if (list == NULL || list->items == NULL || index >= list->len) {
        return NULL;
    }
    field = display_name ? &list->items[index].display_name
                         : &list->items[index].kind;
    if (field->ptr == NULL || memchr(field->ptr, '\0', field->len) != NULL) {
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = field->len;
    }
    return field->ptr;
}

void ovstorage_clear_error(ovstorage_error_t *error)
{
    if (error == NULL) {
        return;
    }
    free(error->message);
    error->code = OVSTORAGE_STATUS_OK;
    error->message = NULL;
    /* Static string owned by the implementation — reset, never freed. */
    error->code_name = NULL;
}

const char *ovstorage_get_error_message(const ovstorage_error_t *error)
{
    return error == NULL ? NULL : error->message;
}

const char *ovstorage_get_error_code_name(const ovstorage_error_t *error)
{
    return error == NULL ? NULL : error->code_name;
}

bool ovstorage_is_status_retryable(ovstorage_status_t status)
{
    return status == OVSTORAGE_STATUS_TRANSIENT ||
           status == OVSTORAGE_STATUS_RESOURCE_EXHAUSTED;
}

/*
 * Stringify the version macros at compile time: a copy answers for its own
 * image, so the string is baked from the OVSTORAGE_VERSION_* this TU sees.
 */
#define OVC_VERSION_STRINGIFY(value) #value
#define OVC_VERSION_STRING(major, minor, patch) \
    OVC_VERSION_STRINGIFY(major) "." OVC_VERSION_STRINGIFY(minor) "." \
        OVC_VERSION_STRINGIFY(patch)

const char *ovstorage_get_version(void)
{
    static const char version[] = OVC_VERSION_STRING(OVSTORAGE_VERSION_MAJOR,
                                                     OVSTORAGE_VERSION_MINOR,
                                                     OVSTORAGE_VERSION_PATCH);
    return version;
}

#undef OVC_VERSION_STRING
#undef OVC_VERSION_STRINGIFY

uint32_t ovstorage_get_plugin_abi_version(void)
{
    return (uint32_t)OVSTORAGE_PLUGIN_ABI_VERSION;
}

/*
 * Status/error taxonomy tables (see internal.h).
 *
 * Kept in the declaration order of the enums they map, so a newly added
 * code shows up as an obvious gap rather than an appended special case.
 */

ovstorage_status_t ovc_status_from_plugin_code(OvStoragePlugin_ErrorCode code)
{
    switch (code) {
    /* Codes with an exact, finer-than-bucket status. */
    case OvStoragePlugin_ErrorCode_NotFound:
        return OVSTORAGE_STATUS_NOT_FOUND;
    case OvStoragePlugin_ErrorCode_AlreadyExists:
        return OVSTORAGE_STATUS_ALREADY_EXISTS;
    case OvStoragePlugin_ErrorCode_PermissionDenied:
        return OVSTORAGE_STATUS_PERMISSION_DENIED;
    case OvStoragePlugin_ErrorCode_PreconditionFailed:
        return OVSTORAGE_STATUS_PRECONDITION_FAILED;
    case OvStoragePlugin_ErrorCode_Conflict:
        return OVSTORAGE_STATUS_CONFLICT;
    case OvStoragePlugin_ErrorCode_DirectoryNotEmpty:
        return OVSTORAGE_STATUS_DIRECTORY_NOT_EMPTY;
    case OvStoragePlugin_ErrorCode_Unsupported:
        return OVSTORAGE_STATUS_UNSUPPORTED;
    case OvStoragePlugin_ErrorCode_InvalidArgument:
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    case OvStoragePlugin_ErrorCode_ObjectModified:
        return OVSTORAGE_STATUS_OBJECT_MODIFIED;
    case OvStoragePlugin_ErrorCode_NoRoute:
        return OVSTORAGE_STATUS_NO_ROUTE;
    case OvStoragePlugin_ErrorCode_Transient:
        return OVSTORAGE_STATUS_TRANSIENT;
    case OvStoragePlugin_ErrorCode_Cancelled:
        return OVSTORAGE_STATUS_CANCELLED;
    case OvStoragePlugin_ErrorCode_IncompatibleType:
        return OVSTORAGE_STATUS_INCOMPATIBLE_TYPE;
    /* ErrorBucket::NotFound — absent object / route / configuration. */
    case OvStoragePlugin_ErrorCode_NotConfigured:
        return OVSTORAGE_STATUS_NOT_FOUND;
    /* The host's own refusal to use a plugin, not a backend's answer
     * about an object: the remedy is a configuration change, so it does
     * not fold onto PermissionDenied. */
    case OvStoragePlugin_ErrorCode_PluginRejected:
        return OVSTORAGE_STATUS_PLUGIN_REJECTED;
    /* ErrorBucket::Permission — authn/authz failures (folded). */
    case OvStoragePlugin_ErrorCode_CredentialExpired:
    case OvStoragePlugin_ErrorCode_CredentialUnavailable:
    case OvStoragePlugin_ErrorCode_AuthRequired:
    case OvStoragePlugin_ErrorCode_AuthCancelled:
    case OvStoragePlugin_ErrorCode_AuthExpired:
        return OVSTORAGE_STATUS_PERMISSION_DENIED;
    /* ErrorBucket::Precondition — server/object state not met. */
    case OvStoragePlugin_ErrorCode_Locked:
    case OvStoragePlugin_ErrorCode_RouteConflict:
    case OvStoragePlugin_ErrorCode_PolicyEpochStale:
    case OvStoragePlugin_ErrorCode_RedirectExpired:
    case OvStoragePlugin_ErrorCode_StagingExpired:
    case OvStoragePlugin_ErrorCode_BrokerRequired:
    case OvStoragePlugin_ErrorCode_StateRootUnavailable:
    case OvStoragePlugin_ErrorCode_ContentMismatch:
    case OvStoragePlugin_ErrorCode_ContentChecksumMismatch:
        return OVSTORAGE_STATUS_PRECONDITION_FAILED;
    /* ErrorBucket::Invalid — malformed / semantically invalid request. */
    case OvStoragePlugin_ErrorCode_AliasChainTooLong:
        return OVSTORAGE_STATUS_INVALID_ARGUMENT;
    /* A read-cap error gets its own status so a host-minted cap error
     * keeps its identity and never folds onto a retryable status. */
    case OvStoragePlugin_ErrorCode_ReadCapExceeded:
        return OVSTORAGE_STATUS_READ_CAP_EXCEEDED;
    /* ErrorBucket::Transient — retryable transient failures. */
    case OvStoragePlugin_ErrorCode_BrokerUnavailable:
    case OvStoragePlugin_ErrorCode_DeadlineExceeded:
    case OvStoragePlugin_ErrorCode_CacheLockContention:
    case OvStoragePlugin_ErrorCode_AuthorizationLeaseExpired:
        return OVSTORAGE_STATUS_TRANSIENT;
    /* ErrorBucket::ResourceExhausted — retryable quota / capacity. */
    case OvStoragePlugin_ErrorCode_ResourceExhausted:
        return OVSTORAGE_STATUS_RESOURCE_EXHAUSTED;
    /* Committed one stage, failed a later one. Bucket is Internal, but it
     * gets its own status: collapsing it onto Internal would hide from a C
     * host that part of the operation is durable, which is the one fact
     * that decides whether retrying or rolling back is safe. */
    case OvStoragePlugin_ErrorCode_PartialCompletion:
        return OVSTORAGE_STATUS_PARTIAL_COMPLETION;
    /* ErrorBucket::Internal — server-side, not blindly retryable. */
    case OvStoragePlugin_ErrorCode_Internal:
    case OvStoragePlugin_ErrorCode_IntegrityFailure:
    case OvStoragePlugin_ErrorCode_CacheCorrupt:
    case OvStoragePlugin_ErrorCode_CommitAmbiguous:
    case OvStoragePlugin_ErrorCode_NetworkFilesystemRefused:
        return OVSTORAGE_STATUS_INTERNAL;
    default:
        /* A code minted by a newer plugin ABI: Internal-equivalent per
         * the unknown-code forward-compat rule. */
        return OVSTORAGE_STATUS_INTERNAL;
    }
}

const char *ovc_plugin_error_code_name(OvStoragePlugin_ErrorCode code)
{
    switch (code) {
    case OvStoragePlugin_ErrorCode_NotFound:
        return "NotFound";
    case OvStoragePlugin_ErrorCode_AlreadyExists:
        return "AlreadyExists";
    case OvStoragePlugin_ErrorCode_PermissionDenied:
        return "PermissionDenied";
    case OvStoragePlugin_ErrorCode_PreconditionFailed:
        return "PreconditionFailed";
    case OvStoragePlugin_ErrorCode_Conflict:
        return "Conflict";
    case OvStoragePlugin_ErrorCode_DirectoryNotEmpty:
        return "DirectoryNotEmpty";
    case OvStoragePlugin_ErrorCode_Unsupported:
        return "Unsupported";
    case OvStoragePlugin_ErrorCode_InvalidArgument:
        return "InvalidArgument";
    case OvStoragePlugin_ErrorCode_IncompatibleType:
        return "IncompatibleType";
    case OvStoragePlugin_ErrorCode_Locked:
        return "Locked";
    case OvStoragePlugin_ErrorCode_Cancelled:
        return "Cancelled";
    case OvStoragePlugin_ErrorCode_DeadlineExceeded:
        return "DeadlineExceeded";
    case OvStoragePlugin_ErrorCode_Transient:
        return "Transient";
    case OvStoragePlugin_ErrorCode_ResourceExhausted:
        return "ResourceExhausted";
    case OvStoragePlugin_ErrorCode_IntegrityFailure:
        return "IntegrityFailure";
    case OvStoragePlugin_ErrorCode_Internal:
        return "Internal";
    case OvStoragePlugin_ErrorCode_BrokerUnavailable:
        return "BrokerUnavailable";
    case OvStoragePlugin_ErrorCode_BrokerRequired:
        return "BrokerRequired";
    case OvStoragePlugin_ErrorCode_RedirectExpired:
        return "RedirectExpired";
    case OvStoragePlugin_ErrorCode_PolicyEpochStale:
        return "PolicyEpochStale";
    case OvStoragePlugin_ErrorCode_AuthorizationLeaseExpired:
        return "AuthorizationLeaseExpired";
    case OvStoragePlugin_ErrorCode_CacheCorrupt:
        return "CacheCorrupt";
    case OvStoragePlugin_ErrorCode_StagingExpired:
        return "StagingExpired";
    case OvStoragePlugin_ErrorCode_CommitAmbiguous:
        return "CommitAmbiguous";
    case OvStoragePlugin_ErrorCode_CacheLockContention:
        return "CacheLockContention";
    case OvStoragePlugin_ErrorCode_StateRootUnavailable:
        return "StateRootUnavailable";
    case OvStoragePlugin_ErrorCode_NetworkFilesystemRefused:
        return "NetworkFilesystemRefused";
    case OvStoragePlugin_ErrorCode_ObjectModified:
        return "ObjectModified";
    case OvStoragePlugin_ErrorCode_NoRoute:
        return "NoRoute";
    case OvStoragePlugin_ErrorCode_RouteConflict:
        return "RouteConflict";
    case OvStoragePlugin_ErrorCode_NotConfigured:
        return "NotConfigured";
    case OvStoragePlugin_ErrorCode_AliasChainTooLong:
        return "AliasChainTooLong";
    case OvStoragePlugin_ErrorCode_CredentialExpired:
        return "CredentialExpired";
    case OvStoragePlugin_ErrorCode_CredentialUnavailable:
        return "CredentialUnavailable";
    case OvStoragePlugin_ErrorCode_AuthRequired:
        return "AuthRequired";
    case OvStoragePlugin_ErrorCode_AuthCancelled:
        return "AuthCancelled";
    case OvStoragePlugin_ErrorCode_AuthExpired:
        return "AuthExpired";
    case OvStoragePlugin_ErrorCode_ContentMismatch:
        return "ContentMismatch";
    case OvStoragePlugin_ErrorCode_ContentChecksumMismatch:
        return "ContentChecksumMismatch";
    case OvStoragePlugin_ErrorCode_PluginRejected:
        return "PluginRejected";
    case OvStoragePlugin_ErrorCode_PartialCompletion:
        return "PartialCompletion";
    case OvStoragePlugin_ErrorCode_ReadCapExceeded:
        return "ReadCapExceeded";
    default:
        return "Internal";
    }
}

const char *ovc_status_code_name(ovstorage_status_t status)
{
    switch (status) {
    case OVSTORAGE_STATUS_OK:
        return NULL;
    case OVSTORAGE_STATUS_NOT_FOUND:
        return "NotFound";
    case OVSTORAGE_STATUS_ALREADY_EXISTS:
        return "AlreadyExists";
    case OVSTORAGE_STATUS_PERMISSION_DENIED:
        return "PermissionDenied";
    case OVSTORAGE_STATUS_PRECONDITION_FAILED:
        return "PreconditionFailed";
    case OVSTORAGE_STATUS_CONFLICT:
        return "Conflict";
    case OVSTORAGE_STATUS_DIRECTORY_NOT_EMPTY:
        return "DirectoryNotEmpty";
    case OVSTORAGE_STATUS_UNSUPPORTED:
        return "Unsupported";
    case OVSTORAGE_STATUS_INVALID_ARGUMENT:
        return "InvalidArgument";
    case OVSTORAGE_STATUS_OBJECT_MODIFIED:
        return "ObjectModified";
    case OVSTORAGE_STATUS_NO_ROUTE:
        return "NoRoute";
    case OVSTORAGE_STATUS_TRANSIENT:
        return "Transient";
    case OVSTORAGE_STATUS_CANCELLED:
        return "Cancelled";
    case OVSTORAGE_STATUS_INCOMPATIBLE_TYPE:
        return "IncompatibleType";
    case OVSTORAGE_STATUS_RESOURCE_EXHAUSTED:
        return "ResourceExhausted";
    case OVSTORAGE_STATUS_PARTIAL_COMPLETION:
        return "PartialCompletion";
    case OVSTORAGE_STATUS_PLUGIN_REJECTED:
        return "PluginRejected";
    case OVSTORAGE_STATUS_READ_CAP_EXCEEDED:
        return "ReadCapExceeded";
    case OVSTORAGE_STATUS_ALREADY_INITIALIZED:
        return "AlreadyInitialized";
    case OVSTORAGE_STATUS_INTERNAL:
        return "Internal";
    default:
        return NULL;
    }
}

/* ------------------------------------------------------------------------- */
/* Credential realm normalization. */

typedef struct ovc_realm_buffer {
    char *data;
    size_t len;
    size_t capacity;
    bool failed;
} ovc_realm_buffer;

static void ovc_realm_append(ovc_realm_buffer *buffer,
                             const char *bytes,
                             size_t length)
{
    char *grown;
    size_t needed;

    if (buffer->failed) {
        return;
    }
    if (length > SIZE_MAX - buffer->len - 1) {
        buffer->failed = true;
        return;
    }
    needed = buffer->len + length + 1;
    if (needed > buffer->capacity) {
        grown = (char *)realloc(buffer->data, needed * 2);
        if (grown == NULL) {
            buffer->failed = true;
            return;
        }
        buffer->data = grown;
        buffer->capacity = needed * 2;
    }
    memcpy(buffer->data + buffer->len, bytes, length);
    buffer->len += length;
    buffer->data[buffer->len] = '\0';
}

static void ovc_realm_append_lower(ovc_realm_buffer *buffer,
                                   const char *bytes,
                                   size_t length)
{
    size_t index;
    char lowered;

    for (index = 0; index < length; ++index) {
        lowered = bytes[index];
        if (lowered >= 'A' && lowered <= 'Z') {
            lowered = (char)(lowered - 'A' + 'a');
        }
        ovc_realm_append(buffer, &lowered, 1);
    }
}

static bool ovc_realm_ascii_equal_nocase(const char *left,
                                         size_t left_len,
                                         const char *right)
{
    size_t index;
    char a;

    if (strlen(right) != left_len) {
        return false;
    }
    for (index = 0; index < left_len; ++index) {
        a = left[index];
        if (a >= 'A' && a <= 'Z') {
            a = (char)(a - 'A' + 'a');
        }
        if (a != right[index]) {
            return false;
        }
    }
    return true;
}

static bool ovc_realm_byte_is_space_or_control(char byte)
{
    return (unsigned char)byte <= 0x20 || byte == 0x7f;
}

/*
 * WHATWG URL canonicalization for the `http`/`https` bodies of `discovery:`
 * and `oidc:` realms, matching what the Rust host's `url::Url::parse`
 * serializes: tab and newline removal, leading/trailing C0-and-space
 * trimming, user info dropped, IPv4 (including hex and octal parts) and IPv6
 * hosts in their canonical spellings, domains through UTS-46 to ASCII, a
 * default port dropped, dot segments resolved, and path bytes outside the
 * path set percent-encoded.
 *
 * UTS-46 mapping is implemented for ASCII and the Latin-1 letters
 * (U+00C0-U+00FF except U+00D7 and U+00F7): upper case maps to lower case and
 * U+00DF stays (nontransitional processing). Unicode input that needs any
 * other mapping is refused rather than spelled differently from the Rust
 * host. An ASCII `xn--` label is already canonical and is accepted whatever
 * script it encodes, when its Punycode round-trips to valid code points;
 * without the UTS-46 tables, a label decoding to a code point the tables
 * disallow beyond controls and noncharacters is accepted here though the
 * Rust host refuses it.
 */

/* An owned byte string the URL steps build. */
typedef struct ovc_realm_text {
    char *data;
    size_t len;
} ovc_realm_text;

static bool ovc_realm_hex_value(char byte, unsigned *out)
{
    if (byte >= '0' && byte <= '9') {
        *out = (unsigned)(byte - '0');
    } else if (byte >= 'a' && byte <= 'f') {
        *out = (unsigned)(byte - 'a' + 10);
    } else if (byte >= 'A' && byte <= 'F') {
        *out = (unsigned)(byte - 'A' + 10);
    } else {
        return false;
    }
    return true;
}

/* Percent-decode `bytes`; an invalid escape stays literal, as WHATWG does. */
static bool ovc_realm_percent_decode(const char *bytes, size_t length,
                                     ovc_realm_text *out)
{
    size_t index;
    unsigned high;
    unsigned low;

    out->data = (char *)malloc(length + 1);
    out->len = 0;
    if (out->data == NULL) {
        return false;
    }
    for (index = 0; index < length; ++index) {
        if (bytes[index] == '%' && index + 2 < length &&
            ovc_realm_hex_value(bytes[index + 1], &high) &&
            ovc_realm_hex_value(bytes[index + 2], &low)) {
            out->data[out->len++] = (char)((high << 4) | low);
            index += 2;
        } else {
            out->data[out->len++] = bytes[index];
        }
    }
    out->data[out->len] = '\0';
    return true;
}

/* Decode one UTF-8 scalar at `*cursor`; false on malformed input. */
static bool ovc_realm_utf8_next(const unsigned char **cursor,
                                const unsigned char *end,
                                uint32_t *out)
{
    const unsigned char *p = *cursor;
    uint32_t value;
    size_t extra;
    size_t index;

    if (p[0] < 0x80) {
        *out = p[0];
        *cursor = p + 1;
        return true;
    }
    if ((p[0] & 0xE0) == 0xC0) {
        value = p[0] & 0x1F;
        extra = 1;
    } else if ((p[0] & 0xF0) == 0xE0) {
        value = p[0] & 0x0F;
        extra = 2;
    } else if ((p[0] & 0xF8) == 0xF0) {
        value = p[0] & 0x07;
        extra = 3;
    } else {
        return false;
    }
    if ((size_t)(end - p) <= extra) {
        return false;
    }
    for (index = 1; index <= extra; ++index) {
        if ((p[index] & 0xC0) != 0x80) {
            return false;
        }
        value = (value << 6) | (p[index] & 0x3F);
    }
    *out = value;
    *cursor = p + extra + 1;
    return true;
}

/* The UTS-46 mapping this host implements; false for anything else. */
static bool ovc_realm_idna_map(uint32_t code, uint32_t *out)
{
    if (code < 0x80) {
        *out = (code >= 'A' && code <= 'Z') ? code + 0x20 : code;
        return true;
    }
    if (code >= 0xC0 && code <= 0xDE && code != 0xD7) {
        *out = code + 0x20;
        return true;
    }
    if (code >= 0xDF && code <= 0xFF && code != 0xF7) {
        *out = code;
        return true;
    }
    return false;
}

static bool ovc_realm_forbidden_domain_byte(unsigned char byte);

/* RFC 3492 bias adaptation. */
static uint32_t ovc_realm_punycode_adapt(uint32_t delta,
                                         uint32_t points,
                                         bool first)
{
    uint32_t k = 0;

    delta = first ? delta / 700 : delta / 2;
    delta += delta / points;
    while (delta > ((36 - 1) * 26) / 2) {
        delta /= 36 - 1;
        k += 36;
    }
    return k + (((36 - 1 + 1) * delta) / (delta + 38));
}

static char ovc_realm_punycode_digit(uint32_t digit)
{
    return (char)(digit < 26 ? 'a' + digit : '0' + (digit - 26));
}

/* Append `xn--` and the RFC 3492 encoding of `codes`. */
static bool ovc_realm_punycode_encode(const uint32_t *codes, size_t count,
                                      ovc_realm_buffer *out)
{
    uint32_t n = 128;
    uint32_t delta = 0;
    uint32_t bias = 72;
    size_t handled = 0;
    size_t basic = 0;
    size_t index;
    char byte;

    ovc_realm_append(out, "xn--", 4);
    for (index = 0; index < count; ++index) {
        if (codes[index] < 0x80) {
            byte = (char)codes[index];
            ovc_realm_append(out, &byte, 1);
            ++basic;
        }
    }
    handled = basic;
    if (basic > 0) {
        ovc_realm_append(out, "-", 1);
    }
    while (handled < count) {
        uint32_t m = UINT32_MAX;

        for (index = 0; index < count; ++index) {
            if (codes[index] >= n && codes[index] < m) {
                m = codes[index];
            }
        }
        if ((uint64_t)(m - n) * (handled + 1) > UINT32_MAX - delta) {
            return false;
        }
        delta += (m - n) * (uint32_t)(handled + 1);
        n = m;
        for (index = 0; index < count; ++index) {
            if (codes[index] < n) {
                ++delta;
            }
            if (codes[index] == n) {
                uint32_t q = delta;
                uint32_t k;

                for (k = 36;; k += 36) {
                    uint32_t t = k <= bias ? 1 : (k >= bias + 26 ? 26 : k - bias);

                    if (q < t) {
                        break;
                    }
                    byte = ovc_realm_punycode_digit(t + (q - t) % (36 - t));
                    ovc_realm_append(out, &byte, 1);
                    q = (q - t) / (36 - t);
                }
                byte = ovc_realm_punycode_digit(q);
                ovc_realm_append(out, &byte, 1);
                bias = ovc_realm_punycode_adapt(delta, (uint32_t)handled + 1,
                                                handled == basic);
                delta = 0;
                ++handled;
            }
        }
        ++delta;
        ++n;
    }
    return !out->failed;
}

/* Decode the RFC 3492 payload after `xn--`. An ASCII label is already in
 * UTS-46 output form, so it is valid when it decodes, its decoded code points
 * are Unicode scalar values with at least one outside ASCII and none an
 * ASCII forbidden domain code point, and re-encoding them reproduces the
 * label. The mapping table is not consulted: it matters only for mapping
 * Unicode input. */
static bool ovc_realm_punycode_label_valid(const char *payload, size_t length)
{
    uint32_t codes[256];
    size_t count = 0;
    size_t basic_end = 0;
    size_t index;
    size_t cursor;
    uint32_t n = 128;
    uint32_t i = 0;
    uint32_t bias = 72;
    bool non_ascii = false;
    ovc_realm_buffer again;
    bool round_trips;

    for (index = 0; index < length; ++index) {
        if (payload[index] == '-') {
            basic_end = index;
        }
    }
    if (length == 0) {
        return false;
    }
    for (index = 0; index < basic_end; ++index) {
        if ((unsigned char)payload[index] >= 0x80 || count >= 256) {
            return false;
        }
        codes[count++] = (unsigned char)payload[index];
    }
    cursor = basic_end > 0 ? basic_end + 1 : 0;
    while (cursor < length) {
        uint32_t old_i = i;
        uint32_t w = 1;
        uint32_t k;

        for (k = 36;; k += 36) {
            char c;
            uint32_t digit;
            uint32_t t;

            if (cursor >= length) {
                return false;
            }
            c = payload[cursor++];
            if (c >= 'a' && c <= 'z') {
                digit = (uint32_t)(c - 'a');
            } else if (c >= 'A' && c <= 'Z') {
                digit = (uint32_t)(c - 'A');
            } else if (c >= '0' && c <= '9') {
                digit = (uint32_t)(c - '0' + 26);
            } else {
                return false;
            }
            if (digit > (UINT32_MAX - i) / w) {
                return false;
            }
            i += digit * w;
            t = k <= bias ? 1 : (k >= bias + 26 ? 26 : k - bias);
            if (digit < t) {
                break;
            }
            if (w > UINT32_MAX / (36 - t)) {
                return false;
            }
            w *= 36 - t;
        }
        if (count >= 256) {
            return false;
        }
        bias = ovc_realm_punycode_adapt(i - old_i, (uint32_t)count + 1,
                                        old_i == 0);
        if (i / (uint32_t)(count + 1) > UINT32_MAX - n) {
            return false;
        }
        n += i / (uint32_t)(count + 1);
        i %= (uint32_t)(count + 1);
        memmove(&codes[i + 1], &codes[i], (count - i) * sizeof(codes[0]));
        codes[i] = n;
        ++count;
        ++i;
    }
    for (index = 0; index < count; ++index) {
        uint32_t code = codes[index];

        if (code >= 0x80) {
            non_ascii = true;
        }
        if (code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF) ||
            (code >= 0x80 && code <= 0x9F) ||
            (code >= 0xFDD0 && code <= 0xFDEF) || (code & 0xFFFE) == 0xFFFE ||
            (code < 0x80 &&
             (ovc_realm_forbidden_domain_byte((unsigned char)code) ||
              (code >= 'A' && code <= 'Z')))) {
            return false;
        }
    }
    if (!non_ascii) {
        return false;
    }
    memset(&again, 0, sizeof(again));
    round_trips = ovc_realm_punycode_encode(codes, count, &again) &&
                  again.len == length + 4;
    if (round_trips) {
        for (index = 0; index < length; ++index) {
            char expected = payload[index];

            if (expected >= 'A' && expected <= 'Z') {
                expected = (char)(expected - 'A' + 'a');
            }
            if (again.data[4 + index] != expected) {
                round_trips = false;
                break;
            }
        }
    }
    free(again.data);
    return round_trips;
}

/* WHATWG forbidden domain code points, checked on the ASCII result. */
static bool ovc_realm_forbidden_domain_byte(unsigned char byte)
{
    return byte <= 0x20 || byte == 0x7F || byte == '#' || byte == '%' ||
           byte == '/' || byte == ':' || byte == '<' || byte == '>' ||
           byte == '?' || byte == '@' || byte == '[' || byte == '\\' ||
           byte == ']' || byte == '^' || byte == '|';
}

/* UTS-46 to ASCII over the decoded host, one label at a time. */
static bool ovc_realm_domain_to_ascii(const ovc_realm_text *host,
                                      ovc_realm_buffer *out)
{
    const unsigned char *cursor = (const unsigned char *)host->data;
    const unsigned char *end = cursor + host->len;
    uint32_t codes[256];
    size_t count;
    size_t index;
    bool non_ascii;
    size_t label_start;

    if (host->len == 0) {
        return false;
    }
    while (cursor <= end) {
        count = 0;
        non_ascii = false;
        while (cursor < end && *cursor != '.') {
            uint32_t code;
            uint32_t mapped;

            if (!ovc_realm_utf8_next(&cursor, end, &code) ||
                !ovc_realm_idna_map(code, &mapped) || count >= 256) {
                return false;
            }
            codes[count++] = mapped;
            non_ascii = non_ascii || mapped >= 0x80;
        }
        label_start = out->len;
        if (non_ascii) {
            /* Punycode copies ASCII code points through unchanged, so a
             * forbidden one (a decoded space or `%`, say) is refused here as
             * it is in an all-ASCII label. */
            for (index = 0; index < count; ++index) {
                if (codes[index] < 0x80 &&
                    ovc_realm_forbidden_domain_byte(
                        (unsigned char)codes[index])) {
                    return false;
                }
            }
            if (!ovc_realm_punycode_encode(codes, count, out)) {
                return false;
            }
        } else {
            for (index = 0; index < count; ++index) {
                char byte = (char)codes[index];

                if (ovc_realm_forbidden_domain_byte((unsigned char)byte)) {
                    return false;
                }
                ovc_realm_append(out, &byte, 1);
            }
            if (out->failed) {
                return false;
            }
            if (count >= 4 && memcmp(out->data + label_start, "xn--", 4) == 0 &&
                !ovc_realm_punycode_label_valid(out->data + label_start + 4,
                                                count - 4)) {
                return false;
            }
        }
        if (cursor >= end) {
            break;
        }
        ovc_realm_append(out, ".", 1);
        ++cursor;
    }
    return !out->failed;
}

/* WHATWG IPv4 number parsing: hex `0x`, octal leading `0`, else decimal. */
static bool ovc_realm_ipv4_number(const char *text, size_t length,
                                  uint64_t *out)
{
    unsigned radix = 10;
    uint64_t value = 0;
    size_t index = 0;
    unsigned digit;

    if (length >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        radix = 16;
        index = 2;
    } else if (length >= 2 && text[0] == '0') {
        radix = 8;
        index = 1;
    }
    if (length == 0) {
        return false;
    }
    for (; index < length; ++index) {
        if (!ovc_realm_hex_value(text[index], &digit) || digit >= radix) {
            return false;
        }
        value = value * radix + digit;
        if (value > UINT64_C(0xFFFFFFFFFF)) {
            return false;
        }
    }
    *out = value;
    return true;
}

/* Whether the last label (ignoring one trailing empty label) is a number. */
static bool ovc_realm_ends_in_number(const char *host, size_t length)
{
    size_t end = length;
    size_t start;
    size_t index;
    uint64_t ignored;

    if (end > 0 && host[end - 1] == '.') {
        --end;
    }
    start = end;
    while (start > 0 && host[start - 1] != '.') {
        --start;
    }
    if (start == end) {
        return false;
    }
    for (index = start; index < end; ++index) {
        if (host[index] < '0' || host[index] > '9') {
            break;
        }
    }
    if (index == end) {
        return true;
    }
    return ovc_realm_ipv4_number(host + start, end - start, &ignored) &&
           end - start >= 2 && host[start] == '0' &&
           (host[start + 1] == 'x' || host[start + 1] == 'X');
}

static bool ovc_realm_ipv4(const char *host, size_t length,
                           ovc_realm_buffer *out)
{
    uint64_t parts[4];
    size_t count = 0;
    size_t start = 0;
    size_t index;
    uint64_t address = 0;
    char text[16];
    int written;

    if (length > 0 && host[length - 1] == '.') {
        --length;
    }
    for (index = 0; index <= length; ++index) {
        if (index == length || host[index] == '.') {
            if (count == 4 ||
                !ovc_realm_ipv4_number(host + start, index - start,
                                       &parts[count])) {
                return false;
            }
            ++count;
            start = index + 1;
        }
    }
    for (index = 0; index + 1 < count; ++index) {
        if (parts[index] > 255) {
            return false;
        }
        address = (address << 8) | parts[index];
    }
    if (parts[count - 1] >= (UINT64_C(1) << (8 * (5 - count)))) {
        return false;
    }
    address = (address << (8 * (5 - count))) + parts[count - 1];
    written = snprintf(text, sizeof(text), "%u.%u.%u.%u",
                       (unsigned)((address >> 24) & 0xFF),
                       (unsigned)((address >> 16) & 0xFF),
                       (unsigned)((address >> 8) & 0xFF),
                       (unsigned)(address & 0xFF));
    if (written <= 0 || (size_t)written >= sizeof(text)) {
        return false;
    }
    ovc_realm_append(out, text, (size_t)written);
    return true;
}

/* WHATWG IPv6 parsing and serialization (longest zero run compressed,
 * lower-case hex, embedded IPv4 written as hex pieces). */
static bool ovc_realm_ipv6(const char *input, size_t length,
                           ovc_realm_buffer *out)
{
    uint16_t pieces[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    size_t piece = 0;
    size_t compress = SIZE_MAX;
    size_t p = 0;
    size_t best_start = SIZE_MAX;
    size_t best_len = 0;
    size_t index;
    char text[8];

    if (length == 0) {
        return false;
    }
    if (input[0] == ':') {
        if (length < 2 || input[1] != ':') {
            return false;
        }
        p = 2;
        compress = ++piece;
    }
    while (p < length) {
        unsigned value = 0;
        size_t digits = 0;
        unsigned digit;

        if (piece == 8) {
            return false;
        }
        if (input[p] == ':') {
            if (compress != SIZE_MAX) {
                return false;
            }
            ++p;
            compress = ++piece;
            continue;
        }
        while (digits < 4 && p < length &&
               ovc_realm_hex_value(input[p], &digit)) {
            value = value * 16 + digit;
            ++p;
            ++digits;
        }
        if (p < length && input[p] == '.') {
            size_t numbers = 0;

            if (digits == 0) {
                return false;
            }
            p -= digits;
            if (piece > 6) {
                return false;
            }
            while (p < length) {
                unsigned ipv4 = 0;
                bool any = false;

                if (numbers > 0) {
                    if (input[p] == '.' && numbers < 4) {
                        ++p;
                    } else {
                        return false;
                    }
                }
                if (p >= length || input[p] < '0' || input[p] > '9') {
                    return false;
                }
                while (p < length && input[p] >= '0' && input[p] <= '9') {
                    if (any && ipv4 == 0) {
                        return false;
                    }
                    ipv4 = ipv4 * 10 + (unsigned)(input[p] - '0');
                    if (ipv4 > 255) {
                        return false;
                    }
                    any = true;
                    ++p;
                }
                pieces[piece] = (uint16_t)(pieces[piece] * 0x100 + ipv4);
                ++numbers;
                if (numbers == 2 || numbers == 4) {
                    ++piece;
                }
            }
            if (numbers != 4) {
                return false;
            }
            break;
        }
        if (p < length && input[p] == ':') {
            ++p;
            if (p >= length) {
                return false;
            }
        } else if (p < length) {
            return false;
        }
        pieces[piece++] = (uint16_t)value;
    }
    if (compress != SIZE_MAX) {
        size_t swaps = piece - compress;

        piece = 7;
        while (piece != 0 && swaps > 0) {
            uint16_t moved = pieces[compress + swaps - 1];

            pieces[compress + swaps - 1] = pieces[piece];
            pieces[piece] = moved;
            --piece;
            --swaps;
        }
    } else if (piece != 8) {
        return false;
    }
    for (index = 0; index < 8;) {
        size_t run = 0;

        while (index + run < 8 && pieces[index + run] == 0) {
            ++run;
        }
        if (run > best_len && run >= 2) {
            best_start = index;
            best_len = run;
        }
        index += run > 0 ? run : 1;
    }
    ovc_realm_append(out, "[", 1);
    for (index = 0; index < 8; ++index) {
        int written;

        if (index == best_start) {
            ovc_realm_append(out, index == 0 ? "::" : ":", index == 0 ? 2 : 1);
            index += best_len - 1;
            continue;
        }
        written = snprintf(text, sizeof(text), "%x", (unsigned)pieces[index]);
        if (written <= 0) {
            return false;
        }
        ovc_realm_append(out, text, (size_t)written);
        if (index != 7) {
            ovc_realm_append(out, ":", 1);
        }
    }
    ovc_realm_append(out, "]", 1);
    return !out->failed;
}

static bool ovc_realm_host(const char *host, size_t length,
                           ovc_realm_buffer *out)
{
    ovc_realm_text decoded;
    ovc_realm_buffer ascii;
    bool ok;

    if (length == 0) {
        return false;
    }
    if (host[0] == '[') {
        if (host[length - 1] != ']') {
            return false;
        }
        return ovc_realm_ipv6(host + 1, length - 2, out);
    }
    if (!ovc_realm_percent_decode(host, length, &decoded)) {
        return false;
    }
    memset(&ascii, 0, sizeof(ascii));
    ok = ovc_utf8_is_valid(decoded.data, decoded.len) &&
         ovc_realm_domain_to_ascii(&decoded, &ascii) && ascii.len != 0;
    free(decoded.data);
    if (ok) {
        if (ovc_realm_ends_in_number(ascii.data, ascii.len)) {
            ok = ovc_realm_ipv4(ascii.data, ascii.len, out);
        } else {
            ovc_realm_append(out, ascii.data, ascii.len);
        }
    }
    free(ascii.data);
    return ok && !out->failed;
}

static bool ovc_realm_segment_is(const char *segment, size_t length,
                                 int dots)
{
    size_t index = 0;
    int seen = 0;

    while (index < length) {
        if (segment[index] == '.') {
            ++index;
        } else if (length - index >= 3 && segment[index] == '%' &&
                   segment[index + 1] == '2' &&
                   (segment[index + 2] == 'e' || segment[index + 2] == 'E')) {
            index += 3;
        } else {
            return false;
        }
        ++seen;
    }
    return seen == dots;
}

static bool ovc_realm_path_byte_encoded(unsigned char byte)
{
    return byte <= 0x20 || byte >= 0x7F || byte == '"' || byte == '#' ||
           byte == '<' || byte == '>' || byte == '?' || byte == '`' ||
           byte == '{' || byte == '}';
}

/* Resolve dot segments of `path` (slashes and backslashes separate them)
 * and append the serialized path, always ending in `/`. */
static bool ovc_realm_path(const char *path, size_t length,
                           ovc_realm_buffer *out)
{
    size_t *starts;
    size_t *lengths;
    size_t count = 0;
    size_t capacity = length + 1;
    size_t index;
    size_t start;
    bool ok = true;

    starts = (size_t *)malloc(capacity * sizeof(*starts));
    lengths = (size_t *)malloc(capacity * sizeof(*lengths));
    if (starts == NULL || lengths == NULL) {
        free(starts);
        free(lengths);
        return false;
    }
    /* The path begins after its leading separator, if any. */
    start = length > 0 && (path[0] == '/' || path[0] == '\\') ? 1 : 0;
    for (index = start; index <= length; ++index) {
        bool last = index == length;

        if (!last && path[index] != '/' && path[index] != '\\') {
            continue;
        }
        if (ovc_realm_segment_is(path + start, index - start, 2)) {
            if (count > 0) {
                --count;
            }
            if (last) {
                starts[count] = 0;
                lengths[count++] = 0;
            }
        } else if (ovc_realm_segment_is(path + start, index - start, 1)) {
            if (last) {
                starts[count] = 0;
                lengths[count++] = 0;
            }
        } else {
            starts[count] = start;
            lengths[count++] = index - start;
        }
        start = index + 1;
    }
    for (index = 0; index < count; ++index) {
        size_t byte;

        ovc_realm_append(out, "/", 1);
        for (byte = 0; byte < lengths[index]; ++byte) {
            unsigned char value =
                (unsigned char)path[starts[index] + byte];

            if (ovc_realm_path_byte_encoded(value)) {
                char escaped[4];

                (void)snprintf(escaped, sizeof(escaped), "%%%02X", value);
                ovc_realm_append(out, escaped, 3);
            } else {
                ovc_realm_append(out, (const char *)&value, 1);
            }
        }
    }
    if (count == 0 || out->data[out->len - 1] != '/') {
        ovc_realm_append(out, "/", 1);
    }
    free(starts);
    free(lengths);
    return ok && !out->failed;
}

/* `<kind>:` has been appended; append the canonical `http[s]://host[:port]/
 * path/` for `body`. */
static bool ovc_realm_url_body(ovc_realm_buffer *out, const char *body)
{
    ovc_realm_text input;
    const char *text;
    const char *end;
    const char *cursor;
    const char *authority;
    const char *authority_end;
    const char *host;
    const char *host_end;
    const char *port;
    const char *scan;
    const char *path_end;
    bool https;
    bool ok = false;
    unsigned long port_value = 0;
    size_t index;
    char port_text[8];
    int written;

    /* WHATWG strips tab and newline everywhere and trims C0 and space. */
    input.data = (char *)malloc(strlen(body) + 1);
    input.len = 0;
    if (input.data == NULL) {
        return false;
    }
    for (index = 0; body[index] != '\0'; ++index) {
        if (body[index] != '\t' && body[index] != '\n' && body[index] != '\r') {
            input.data[input.len++] = body[index];
        }
    }
    input.data[input.len] = '\0';
    text = input.data;
    end = input.data + input.len;
    while (text < end && (unsigned char)*text <= 0x20) {
        ++text;
    }
    while (end > text && (unsigned char)end[-1] <= 0x20) {
        --end;
    }
    cursor = text;
    while (cursor < end && *cursor != ':') {
        ++cursor;
    }
    if (cursor == end) {
        goto done;
    }
    if (ovc_realm_ascii_equal_nocase(text, (size_t)(cursor - text), "https")) {
        https = true;
    } else if (ovc_realm_ascii_equal_nocase(text, (size_t)(cursor - text),
                                            "http")) {
        https = false;
    } else {
        goto done;
    }
    ++cursor;
    /* Special schemes ignore any run of slashes before the authority. */
    while (cursor < end && (*cursor == '/' || *cursor == '\\')) {
        ++cursor;
    }
    authority = cursor;
    authority_end = authority;
    while (authority_end < end && *authority_end != '/' &&
           *authority_end != '\\' && *authority_end != '?' &&
           *authority_end != '#') {
        ++authority_end;
    }
    host = authority;
    for (scan = authority; scan < authority_end; ++scan) {
        if (*scan == '@') {
            host = scan + 1;
        }
    }
    if (host < authority_end && *host == '[') {
        host_end = host;
        while (host_end < authority_end && *host_end != ']') {
            ++host_end;
        }
        if (host_end == authority_end) {
            goto done;
        }
        ++host_end;
    } else {
        host_end = host;
        while (host_end < authority_end && *host_end != ':') {
            ++host_end;
        }
    }
    port = NULL;
    if (host_end < authority_end) {
        if (*host_end != ':') {
            goto done;
        }
        port = host_end + 1;
        for (scan = port; scan < authority_end; ++scan) {
            if (*scan < '0' || *scan > '9') {
                goto done;
            }
            port_value = port_value * 10UL + (unsigned long)(*scan - '0');
            if (port_value > 65535UL) {
                goto done;
            }
        }
        if (port == authority_end) {
            port = NULL; /* `host:` names no port. */
        }
    }
    ovc_realm_append(out, https ? "https://" : "http://", https ? 8 : 7);
    if (!ovc_realm_host(host, (size_t)(host_end - host), out)) {
        goto done;
    }
    if (port != NULL && port_value != (https ? 443UL : 80UL)) {
        written = snprintf(port_text, sizeof(port_text), ":%lu", port_value);
        if (written <= 0 || (size_t)written >= sizeof(port_text)) {
            goto done;
        }
        ovc_realm_append(out, port_text, (size_t)written);
    }
    path_end = authority_end;
    while (path_end < end && *path_end != '?' && *path_end != '#') {
        ++path_end;
    }
    ok = ovc_realm_path(authority_end, (size_t)(path_end - authority_end),
                        out);

done:
    free(input.data);
    return ok && !out->failed;
}

/* `host[:port]`: the host takes the same canonicalization a URL host does;
 * the port is a decimal u16 written back as a number, never dropped, since
 * Nucleus has no default port. */
static bool ovc_realm_nucleus_body(ovc_realm_buffer *out, const char *body)
{
    const char *start;
    const char *end;
    const char *scheme_end;
    const char *scan;
    const char *colon;
    const char *host_end;
    unsigned long port_value = 0;
    bool has_port = false;
    char port_text[8];
    int written;

    scheme_end = strstr(body, "://");
    if (scheme_end != NULL) {
        start = scheme_end + 3;
        end = strchr(start, '/');
        if (end == NULL) {
            end = start + strlen(start);
        }
    } else {
        start = body;
        end = body + strlen(body);
        if (end > start && end[-1] == '/') {
            --end;
        }
    }
    if (end == start) {
        return false;
    }
    for (scan = start; scan < end; ++scan) {
        if (*scan == '/' || *scan == '?' || *scan == '#' || *scan == '@' ||
            ovc_realm_byte_is_space_or_control(*scan)) {
            return false;
        }
    }
    colon = NULL;
    for (scan = start; scan < end; ++scan) {
        if (*scan == ':') {
            colon = scan;
        }
    }
    host_end = end;
    if (colon != NULL && colon + 1 < end) {
        bool digits = true;
        bool host_has_colon = false;

        for (scan = colon + 1; scan < end; ++scan) {
            if (*scan < '0' || *scan > '9') {
                digits = false;
            }
        }
        for (scan = start; scan < colon; ++scan) {
            if (*scan == ':') {
                host_has_colon = true;
            }
        }
        if (digits && (!host_has_colon || (colon > start && colon[-1] == ']'))) {
            for (scan = colon + 1; scan < end; ++scan) {
                port_value = port_value * 10UL + (unsigned long)(*scan - '0');
                if (port_value > 65535UL) {
                    return false;
                }
            }
            has_port = true;
            host_end = colon;
        }
    }
    if (!ovc_realm_host(start, (size_t)(host_end - start), out)) {
        return false;
    }
    if (has_port) {
        written = snprintf(port_text, sizeof(port_text), ":%lu", port_value);
        if (written <= 0 || (size_t)written >= sizeof(port_text)) {
            return false;
        }
        ovc_realm_append(out, port_text, (size_t)written);
    }
    ovc_realm_append(out, "/", 1);
    return !out->failed;
}

char *ovc_realm_normalize(const char *realm)
{
    ovc_realm_buffer out;
    const char *colon;
    const char *body;
    size_t kind_len;
    bool ok;

    if (realm == NULL || !ovc_utf8_is_valid(realm, strlen(realm))) {
        return NULL;
    }
    colon = strchr(realm, ':');
    if (colon == NULL) {
        return NULL;
    }
    kind_len = (size_t)(colon - realm);
    body = colon + 1;
    if (*body == '\0') {
        return NULL;
    }
    memset(&out, 0, sizeof(out));
    if (ovc_realm_ascii_equal_nocase(realm, kind_len, "discovery") ||
        ovc_realm_ascii_equal_nocase(realm, kind_len, "oidc")) {
        ovc_realm_append_lower(&out, realm, kind_len + 1);
        ok = ovc_realm_url_body(&out, body);
    } else if (ovc_realm_ascii_equal_nocase(realm, kind_len, "nucleus")) {
        ovc_realm_append(&out, "nucleus:", 8);
        ok = ovc_realm_nucleus_body(&out, body);
    } else {
        ok = false;
    }
    if (!ok || out.failed) {
        free(out.data);
        return NULL;
    }
    return out.data;
}

void ovc_bytes_adopt_abi(ovstorage_bytes_t *out,
                         uint8_t *abi_allocation,
                         size_t len)
{
    out->data = abi_allocation;
    out->len = len;
    out->free_ctx = (void *)((uintptr_t)abi_allocation | (uintptr_t)1);
}

bool ovc_bytes_owner_is_abi(const ovstorage_bytes_t *bytes)
{
    return bytes != NULL &&
           ((uintptr_t)bytes->free_ctx & (uintptr_t)1) != (uintptr_t)0;
}

void ovstorage_destroy_bytes(ovstorage_bytes_t *bytes)
{
    if (bytes == NULL) {
        return;
    }
    if (ovc_bytes_owner_is_mapping(bytes)) {
        ovc_mapped_bytes_release(bytes->free_ctx);
    } else if (ovc_bytes_owner_is_abi(bytes)) {
        ovc_abi_free((void *)((uintptr_t)bytes->free_ctx & ~(uintptr_t)1));
    } else {
        free(bytes->free_ctx);
    }
    bytes->data = NULL;
    bytes->len = 0;
    bytes->free_ctx = NULL;
}

void ovstorage_clear_access_decision(ovstorage_access_decision_t *decision)
{
    if (decision == NULL) {
        return;
    }
    free(decision->reason);
    decision->reason = NULL;
}

ovstorage_config_value_t *ovstorage_create_config_value_from_bool(bool value)
{
    ovstorage_config_value_t *result;

    result = (ovstorage_config_value_t *)malloc(sizeof(*result));
    if (result == NULL) {
        return NULL;
    }
    result->kind = OVSTORAGE_CONFIG_VALUE_KIND_BOOL;
    result->payload.boolean = value;
    return result;
}

ovstorage_config_value_t *ovstorage_create_config_value_from_int(int64_t value)
{
    ovstorage_config_value_t *result;

    result = (ovstorage_config_value_t *)malloc(sizeof(*result));
    if (result == NULL) {
        return NULL;
    }
    result->kind = OVSTORAGE_CONFIG_VALUE_KIND_INT;
    result->payload.integer = value;
    return result;
}

static ovstorage_config_value_t *ovc_config_value_create_string(
    ovstorage_config_value_kind_t kind,
    const char *value)
{
    ovstorage_config_value_t *result;
    char *copy;

    if (value == NULL || !ovc_string_is_utf8(value)) {
        return NULL;
    }
    copy = ovc_string_duplicate(value);
    if (copy == NULL) {
        return NULL;
    }
    result = (ovstorage_config_value_t *)malloc(sizeof(*result));
    if (result == NULL) {
        free(copy);
        return NULL;
    }
    result->kind = kind;
    result->payload.string = copy;
    return result;
}

ovstorage_config_value_t *ovstorage_create_config_value_from_string(const char *value)
{
    return ovc_config_value_create_string(OVSTORAGE_CONFIG_VALUE_KIND_STRING,
                                          value);
}

ovstorage_config_value_t *ovstorage_create_config_value_from_toml(const char *toml)
{
    return ovc_config_value_create_string(OVSTORAGE_CONFIG_VALUE_KIND_TOML,
                                          toml);
}

bool ovstorage_get_config_value_as_bool(const ovstorage_config_value_t *value)
{
    if (value == NULL || value->kind != OVSTORAGE_CONFIG_VALUE_KIND_BOOL) {
        return false;
    }
    return value->payload.boolean;
}

int64_t ovstorage_get_config_value_as_int(const ovstorage_config_value_t *value)
{
    if (value == NULL || value->kind != OVSTORAGE_CONFIG_VALUE_KIND_INT) {
        return 0;
    }
    return value->payload.integer;
}

const char *ovstorage_get_config_value_as_string(
    const ovstorage_config_value_t *value)
{
    if (value == NULL || value->kind != OVSTORAGE_CONFIG_VALUE_KIND_STRING) {
        return NULL;
    }
    return value->payload.string;
}

const char *ovstorage_get_config_value_as_toml(
    const ovstorage_config_value_t *value)
{
    if (value == NULL || value->kind != OVSTORAGE_CONFIG_VALUE_KIND_TOML) {
        return NULL;
    }
    return value->payload.string;
}

ovstorage_config_value_kind_t ovstorage_get_config_value_kind(
    const ovstorage_config_value_t *value)
{
    return value == NULL ? OVSTORAGE_CONFIG_VALUE_KIND_STRING : value->kind;
}

void ovstorage_destroy_config_value(ovstorage_config_value_t *value)
{
    if (value == NULL) {
        return;
    }
    if (value->kind == OVSTORAGE_CONFIG_VALUE_KIND_STRING ||
        value->kind == OVSTORAGE_CONFIG_VALUE_KIND_TOML) {
        free(value->payload.string);
    }
    free(value);
}

ovstorage_update_metadata_options_t *ovstorage_create_update_metadata_options(void)
{
    return (ovstorage_update_metadata_options_t *)calloc(
        1, sizeof(ovstorage_update_metadata_options_t));
}

void ovstorage_destroy_update_metadata_options(
    ovstorage_update_metadata_options_t *options)
{
    size_t index;

    if (options == NULL) {
        return;
    }
    ovc_metadata_destroy(options->set_entries, options->set_len);
    for (index = 0; index < options->remove_len; ++index) {
        free(options->remove_keys[index]);
    }
    free(options->remove_keys);
    free(options);
}

ovstorage_status_t ovstorage_set_metadata_option(
    ovstorage_update_metadata_options_t *options,
    const char *key,
    const char *value,
    ovstorage_error_t *out_error)
{
    char *key_copy;
    char *value_copy;

    if (options == NULL) {
        return ovc_invalid_argument(out_error, "options must not be null");
    }
    if (key == NULL) {
        return ovc_invalid_argument(out_error, "key must not be null");
    }
    if (!ovc_string_is_utf8(key)) {
        return ovc_invalid_argument(out_error, "key is not UTF-8");
    }
    if (value == NULL) {
        return ovc_invalid_argument(out_error, "value must not be null");
    }
    if (!ovc_string_is_utf8(value)) {
        return ovc_invalid_argument(out_error, "value is not UTF-8");
    }

    key_copy = ovc_string_duplicate(key);
    if (key_copy == NULL) {
        return ovc_allocation_failed(out_error);
    }
    value_copy = ovc_string_duplicate(value);
    if (value_copy == NULL) {
        free(key_copy);
        return ovc_allocation_failed(out_error);
    }
    if (!ovc_set_entries_reserve(options)) {
        free(key_copy);
        free(value_copy);
        return ovc_allocation_failed(out_error);
    }
    options->set_entries[options->set_len].key = key_copy;
    options->set_entries[options->set_len].value = value_copy;
    ++options->set_len;
    ovstorage_clear_error(out_error);
    return OVSTORAGE_STATUS_OK;
}

ovstorage_status_t ovstorage_remove_metadata_option(
    ovstorage_update_metadata_options_t *options,
    const char *key,
    ovstorage_error_t *out_error)
{
    char *key_copy;

    if (options == NULL) {
        return ovc_invalid_argument(out_error, "options must not be null");
    }
    if (key == NULL) {
        return ovc_invalid_argument(out_error, "key must not be null");
    }
    if (!ovc_string_is_utf8(key)) {
        return ovc_invalid_argument(out_error, "key is not UTF-8");
    }
    key_copy = ovc_string_duplicate(key);
    if (key_copy == NULL) {
        return ovc_allocation_failed(out_error);
    }
    if (!ovc_remove_keys_reserve(options)) {
        free(key_copy);
        return ovc_allocation_failed(out_error);
    }
    options->remove_keys[options->remove_len] = key_copy;
    ++options->remove_len;
    ovstorage_clear_error(out_error);
    return OVSTORAGE_STATUS_OK;
}

void ovc_checksums_destroy(const ovstorage_checksum_entry_t *entries,
                          size_t length)
{
    size_t index;

    if (entries == NULL) {
        return;
    }
    for (index = 0; index < length; ++index) {
        free((void *)entries[index].algorithm);
        free((void *)entries[index].bytes);
    }
    free((void *)entries);
}

static bool ovc_checksums_clone(const ovstorage_checksum_entry_t *source,
                                size_t length,
                                ovstorage_checksum_entry_t **out)
{
    ovstorage_checksum_entry_t *copy;
    uint8_t *bytes;
    size_t index;

    *out = NULL;
    if (length == 0) {
        return true;
    }
    if (source == NULL || length > SIZE_MAX / sizeof(*copy)) {
        return false;
    }
    copy = (ovstorage_checksum_entry_t *)calloc(length, sizeof(*copy));
    if (copy == NULL) {
        return false;
    }
    for (index = 0; index < length; ++index) {
        copy[index].algorithm =
            source[index].algorithm == NULL
                ? NULL
                : ovc_string_duplicate(source[index].algorithm);
        if (source[index].algorithm != NULL &&
            copy[index].algorithm == NULL) {
            ovc_checksums_destroy(copy, index + 1);
            return false;
        }
        copy[index].bytes_len = source[index].bytes_len;
        if (source[index].bytes_len != 0) {
            bytes = (uint8_t *)malloc(source[index].bytes_len);
            if (bytes == NULL) {
                ovc_checksums_destroy(copy, index + 1);
                return false;
            }
            memcpy(bytes, source[index].bytes, source[index].bytes_len);
            copy[index].bytes = bytes;
        }
    }
    *out = copy;
    return true;
}

void ovc_info_clear(ovstorage_info_t *info)
{
    if (info == NULL) {
        return;
    }
    free((void *)info->address);
    free((void *)info->etag);
    free((void *)info->version);
    free((void *)info->modified_by);
    free((void *)info->versioned_address);
    ovc_metadata_destroy(info->user_metadata, info->user_metadata_len);
    ovc_metadata_destroy(info->system_metadata, info->system_metadata_len);
    ovc_checksums_destroy(info->checksums, info->checksums_len);
    memset(info, 0, sizeof(*info));
}

void ovstorage_destroy_info(ovstorage_info_t *info)
{
    if (info == NULL) {
        return;
    }
    ovc_info_clear(info);
    free(info);
}

ovstorage_info_t *ovstorage_clone_info(const ovstorage_info_t *info)
{
    ovstorage_info_t *copy;
    ovc_metadata_entry *user_metadata;
    ovc_metadata_entry *system_metadata;
    ovstorage_checksum_entry_t *checksums;

    if (info == NULL) {
        return NULL;
    }
    copy = (ovstorage_info_t *)calloc(1, sizeof(*copy));
    if (copy == NULL) {
        return NULL;
    }
    copy->kind = info->kind;
    copy->has_size = info->has_size;
    copy->size = info->size;
    copy->has_mtime_unix_nanos = info->has_mtime_unix_nanos;
    copy->mtime_unix_nanos = info->mtime_unix_nanos;
    copy->user_metadata_len = info->user_metadata_len;
    copy->system_metadata_len = info->system_metadata_len;
    copy->has_effective_permissions = info->has_effective_permissions;
    copy->effective_permissions = info->effective_permissions;
    copy->etag_strength = info->etag_strength;
    copy->address =
        info->address == NULL ? NULL : ovc_string_duplicate(info->address);
    copy->etag = info->etag == NULL ? NULL : ovc_string_duplicate(info->etag);
    copy->version =
        info->version == NULL ? NULL : ovc_string_duplicate(info->version);
    copy->modified_by = info->modified_by == NULL
                            ? NULL
                            : ovc_string_duplicate(info->modified_by);
    copy->versioned_address =
        info->versioned_address == NULL
            ? NULL
            : ovc_string_duplicate(info->versioned_address);
    if ((info->address != NULL && copy->address == NULL) ||
        (info->etag != NULL && copy->etag == NULL) ||
        (info->version != NULL && copy->version == NULL) ||
        (info->modified_by != NULL && copy->modified_by == NULL) ||
        (info->versioned_address != NULL &&
         copy->versioned_address == NULL)) {
        ovstorage_destroy_info(copy);
        return NULL;
    }
    if (!ovc_metadata_clone(
            info->user_metadata, info->user_metadata_len, &user_metadata)) {
        ovstorage_destroy_info(copy);
        return NULL;
    }
    copy->user_metadata = user_metadata;
    if (!ovc_metadata_clone(info->system_metadata,
                            info->system_metadata_len,
                            &system_metadata)) {
        ovstorage_destroy_info(copy);
        return NULL;
    }
    copy->system_metadata = system_metadata;
    if (!ovc_checksums_clone(
            info->checksums, info->checksums_len, &checksums)) {
        ovstorage_destroy_info(copy);
        return NULL;
    }
    copy->checksums = checksums;
    copy->checksums_len = info->checksums_len;
    return copy;
}

void ovstorage_destroy_local_delegate(ovstorage_local_delegate_t *delegate)
{
    if (delegate == NULL) {
        return;
    }
    if (delegate->release != NULL) {
        delegate->release(delegate->release_context);
    }
    ovstorage_destroy_info(delegate->info);
    free(delegate->path);
    free(delegate);
}

const ovstorage_info_t *ovstorage_get_local_delegate_info(
    const ovstorage_local_delegate_t *delegate)
{
    return delegate == NULL ? NULL : delegate->info;
}

const char *ovstorage_get_local_delegate_path(
    const ovstorage_local_delegate_t *delegate)
{
    return delegate == NULL ? NULL : delegate->path;
}

bool ovstorage_is_local_delegate_pinned(
    const ovstorage_local_delegate_t *delegate)
{
    /* The plugin lease's drop_fn becomes `release`; a delegate without one
     * carries no lease. */
    return delegate != NULL && delegate->release != NULL;
}

void ovstorage_destroy_kind_descriptor_list(
    ovstorage_kind_descriptor_list_t *list)
{
    if (list == NULL) {
        return;
    }
    free(list->items);
    free(list->string_storage);
    free(list);
}

const char *ovstorage_get_kind_descriptor_list_item_display_name(
    const ovstorage_kind_descriptor_list_t *list,
    size_t index,
    size_t *out_len)
{
    return ovc_kind_descriptor_field(list, index, out_len, true);
}

const char *ovstorage_get_kind_descriptor_list_item_kind(
    const ovstorage_kind_descriptor_list_t *list,
    size_t index,
    size_t *out_len)
{
    return ovc_kind_descriptor_field(list, index, out_len, false);
}

int32_t ovstorage_get_kind_descriptor_list_item_layer_type(
    const ovstorage_kind_descriptor_list_t *list,
    size_t index)
{
    if (list == NULL || list->items == NULL || index >= list->len) {
        return -1;
    }
    return list->items[index].layer_type;
}

size_t ovstorage_get_kind_descriptor_list_len(
    const ovstorage_kind_descriptor_list_t *list)
{
    return list == NULL ? 0 : list->len;
}
