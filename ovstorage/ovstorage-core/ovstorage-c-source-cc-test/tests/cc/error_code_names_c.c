/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "../../../../ovstorage-c-source/src/internal.h"
#include "ovstorage.h"
#include "ovstorage_plugin.h"

#include <stdio.h>
#include <string.h>

/* Literal expectations are independent of the implementation's name tables.
 * Each row also carries its cbindgen variant identifier, which is the Rust
 * ErrorCode variant's name. The Rust cross-check joins on that identifier, so
 * it does not need the plugin SDK's marshalling code in the build graph. */
#define OVC_PLUGIN_ROW(variant, name) \
    {OvStoragePlugin_ErrorCode_##variant, #variant, name}

static const struct {
    OvStoragePlugin_ErrorCode code;
    const char *variant;
    const char *name;
} plugin_names[] = {
    OVC_PLUGIN_ROW(NotFound, "NotFound"),
    OVC_PLUGIN_ROW(AlreadyExists, "AlreadyExists"),
    OVC_PLUGIN_ROW(PermissionDenied, "PermissionDenied"),
    OVC_PLUGIN_ROW(PreconditionFailed, "PreconditionFailed"),
    OVC_PLUGIN_ROW(Conflict, "Conflict"),
    OVC_PLUGIN_ROW(DirectoryNotEmpty, "DirectoryNotEmpty"),
    OVC_PLUGIN_ROW(Unsupported, "Unsupported"),
    OVC_PLUGIN_ROW(InvalidArgument, "InvalidArgument"),
    OVC_PLUGIN_ROW(IncompatibleType, "IncompatibleType"),
    OVC_PLUGIN_ROW(Locked, "Locked"),
    OVC_PLUGIN_ROW(Cancelled, "Cancelled"),
    OVC_PLUGIN_ROW(DeadlineExceeded, "DeadlineExceeded"),
    OVC_PLUGIN_ROW(Transient, "Transient"),
    OVC_PLUGIN_ROW(ResourceExhausted, "ResourceExhausted"),
    OVC_PLUGIN_ROW(IntegrityFailure, "IntegrityFailure"),
    OVC_PLUGIN_ROW(Internal, "Internal"),
    OVC_PLUGIN_ROW(BrokerUnavailable, "BrokerUnavailable"),
    OVC_PLUGIN_ROW(BrokerRequired, "BrokerRequired"),
    OVC_PLUGIN_ROW(RedirectExpired, "RedirectExpired"),
    OVC_PLUGIN_ROW(PolicyEpochStale, "PolicyEpochStale"),
    OVC_PLUGIN_ROW(AuthorizationLeaseExpired, "AuthorizationLeaseExpired"),
    OVC_PLUGIN_ROW(CacheCorrupt, "CacheCorrupt"),
    OVC_PLUGIN_ROW(StagingExpired, "StagingExpired"),
    OVC_PLUGIN_ROW(CommitAmbiguous, "CommitAmbiguous"),
    OVC_PLUGIN_ROW(CacheLockContention, "CacheLockContention"),
    OVC_PLUGIN_ROW(StateRootUnavailable, "StateRootUnavailable"),
    OVC_PLUGIN_ROW(NetworkFilesystemRefused, "NetworkFilesystemRefused"),
    OVC_PLUGIN_ROW(ObjectModified, "ObjectModified"),
    OVC_PLUGIN_ROW(NoRoute, "NoRoute"),
    OVC_PLUGIN_ROW(RouteConflict, "RouteConflict"),
    OVC_PLUGIN_ROW(NotConfigured, "NotConfigured"),
    OVC_PLUGIN_ROW(AliasChainTooLong, "AliasChainTooLong"),
    OVC_PLUGIN_ROW(CredentialExpired, "CredentialExpired"),
    OVC_PLUGIN_ROW(CredentialUnavailable, "CredentialUnavailable"),
    OVC_PLUGIN_ROW(AuthRequired, "AuthRequired"),
    OVC_PLUGIN_ROW(AuthCancelled, "AuthCancelled"),
    OVC_PLUGIN_ROW(AuthExpired, "AuthExpired"),
    OVC_PLUGIN_ROW(ContentMismatch, "ContentMismatch"),
    OVC_PLUGIN_ROW(ContentChecksumMismatch, "ContentChecksumMismatch"),
    OVC_PLUGIN_ROW(PluginRejected, "PluginRejected"),
    OVC_PLUGIN_ROW(PartialCompletion, "PartialCompletion"),
    OVC_PLUGIN_ROW(ReadCapExceeded, "ReadCapExceeded"),
};

static const struct {
    OvStorage_Status status;
    const char *name;
} status_names[] = {
    {OvStorage_Status_Ok, NULL},
    {OvStorage_Status_NotFound, "NotFound"},
    {OvStorage_Status_AlreadyExists, "AlreadyExists"},
    {OvStorage_Status_PermissionDenied, "PermissionDenied"},
    {OvStorage_Status_PreconditionFailed, "PreconditionFailed"},
    {OvStorage_Status_Conflict, "Conflict"},
    {OvStorage_Status_DirectoryNotEmpty, "DirectoryNotEmpty"},
    {OvStorage_Status_Unsupported, "Unsupported"},
    {OvStorage_Status_InvalidArgument, "InvalidArgument"},
    {OvStorage_Status_ObjectModified, "ObjectModified"},
    {OvStorage_Status_NoRoute, "NoRoute"},
    {OvStorage_Status_Transient, "Transient"},
    {OvStorage_Status_Cancelled, "Cancelled"},
    {OvStorage_Status_IncompatibleType, "IncompatibleType"},
    {OvStorage_Status_ResourceExhausted, "ResourceExhausted"},
    {OvStorage_Status_PartialCompletion, "PartialCompletion"},
    {OvStorage_Status_PluginRejected, "PluginRejected"},
    {OvStorage_Status_ReadCapExceeded, "ReadCapExceeded"},
    {OvStorage_Status_AlreadyInitialized, "AlreadyInitialized"},
    {OvStorage_Status_Internal, "Internal"},
};

static int check_name(const char *table, int code,
                      const char *expected, const char *actual)
{
    if (expected == NULL ? actual != NULL
                         : actual == NULL || strcmp(expected, actual) != 0) {
        fprintf(stderr, "%s row %d: expected %s, got %s\n", table, code,
                expected == NULL ? "NULL" : expected,
                actual == NULL ? "NULL" : actual);
        return 1;
    }
    return 0;
}

/* The tables cover 42 plugin codes and 20 status codes; a row added or
   dropped without updating this count fails the build. A compile-time check
   (C99-portable form), since MSVC's C4127 rejects a runtime test of a
   constant under /W4 /WX. */
typedef char error_code_names_plugin_rows[(sizeof(plugin_names) / sizeof(plugin_names[0]) == 42) ? 1 : -1];
typedef char error_code_names_status_rows[(sizeof(status_names) / sizeof(status_names[0]) == 20) ? 1 : -1];

int ovstorage_c_source_error_code_names_contract(void)
{
    size_t i;
    int failed = 0;

    for (i = 0; i < sizeof(plugin_names) / sizeof(plugin_names[0]); ++i) {
        failed |= check_name("plugin", (int)plugin_names[i].code,
                             plugin_names[i].name,
                             ovc_plugin_error_code_name(plugin_names[i].code));
    }
    for (i = 0; i < sizeof(status_names) / sizeof(status_names[0]); ++i) {
        failed |= check_name("status", (int)status_names[i].status,
                             status_names[i].name,
                             ovc_status_code_name(status_names[i].status));
    }
    failed |= check_name("plugin", 0x7fffffff, "Internal",
                         ovc_plugin_error_code_name((OvStoragePlugin_ErrorCode)0x7fffffff));
    failed |= check_name("status", 0x7ffffffe, NULL,
                         ovc_status_code_name((OvStorage_Status)0x7ffffffe));
    return failed;
}

int ovstorage_c_source_read_cap_retryability_contract(void)
{
    return OvStoragePlugin_ErrorCode_ReadCapExceeded != 41 ||
           OvStorage_Status_ReadCapExceeded != 17 ||
           ovstorage_status_is_retryable(OvStorage_Status_ReadCapExceeded) ||
           !ovstorage_status_is_retryable(OvStorage_Status_ResourceExhausted) ||
           ovc_status_from_plugin_code(OvStoragePlugin_ErrorCode_ReadCapExceeded) !=
               OvStorage_Status_ReadCapExceeded ||
           OvStorage_Status_ReadCapExceeded == OvStorage_Status_ResourceExhausted;
}

const char *ovstorage_c_source_plugin_error_code_name(int code)
{
    return ovc_plugin_error_code_name((OvStoragePlugin_ErrorCode)code);
}

size_t ovstorage_c_source_plugin_error_code_row_count(void)
{
    return sizeof(plugin_names) / sizeof(plugin_names[0]);
}

/* Returns 1 and stores the code for `variant`, or 0 when no row names it. */
int ovstorage_c_source_plugin_error_code_for_variant(const char *variant, int *out_code)
{
    size_t i;

    for (i = 0; i < sizeof(plugin_names) / sizeof(plugin_names[0]); ++i) {
        if (strcmp(plugin_names[i].variant, variant) == 0) {
            *out_code = (int)plugin_names[i].code;
            return 1;
        }
    }
    return 0;
}
