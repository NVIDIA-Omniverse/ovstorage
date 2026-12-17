/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/* The Windows hold contracts below reach the primitives' fallback through
 * this seam (win32_file_primitives.h); it must precede the first include of
 * that header, which internal.h makes. */
#define OVC_WIN32_FILE_PRIMITIVES_TEST_SEAM 1

#include "../../../../ovstorage-c-source/src/internal.h"

#include "../../../../ovstorage-c-source/src/temp_dir.h"

#include "file_url.h"

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include "windows_posix_compat.h"
#define unlink(path) ovc_test_remove_file(path)
#define rmdir(path) ovc_test_remove_dir(path)
#define strerror(error) ovc_test_strerror(error)
#else
#include "native_watch_common.h"
#include <dirent.h>
#include <pthread.h>
#include <unistd.h>
#endif

#if defined(NDEBUG)
#error "The ownership contract requires assertions"
#endif

static void test_bytes_ownership(void)
{
    OvStorage_Bytes bytes = {0};
    int abi;
    size_t test_case;

    ovstorage_bytes_destroy(NULL);
    assert(!ovc_bytes_owner_is_abi(NULL));
    assert(!ovc_bytes_owner_is_abi(&bytes));
    ovstorage_bytes_destroy(&bytes);

    for (abi = 0; abi <= 1; ++abi) {
        for (test_case = 0; test_case < 3; ++test_case) {
            size_t len = test_case == 0 ? 0 : 4;
            uint8_t *allocation = abi != 0
                                      ? (uint8_t *)ovc_abi_alloc(len)
                                      : (uint8_t *)malloc(len == 0 ? 1 : len);
            assert(allocation != NULL);
            memset(allocation, 0x5a, len);
            if (abi != 0) {
                ovc_bytes_adopt_abi(&bytes, allocation, len);
            } else {
                /* Caller-constructed write-stream chunks use the C heap. */
                bytes.data = allocation;
                bytes.len = len;
                bytes.free_ctx = allocation;
            }
            assert(bytes.data == allocation);
            assert(bytes.len == len);
            assert(ovc_bytes_owner_is_abi(&bytes) == (abi != 0));
            if (test_case == 2) {
                /* Only the owner determines the allocator and base pointer. */
                bytes.data = allocation + 1;
                bytes.len = len - 1;
                assert(bytes.data[0] == 0x5a);
            }
            ovstorage_bytes_destroy(&bytes);
            assert(bytes.data == NULL && bytes.len == 0 && bytes.free_ctx == NULL);
            assert(!ovc_bytes_owner_is_abi(&bytes));
            ovstorage_bytes_destroy(&bytes);
            assert(bytes.data == NULL && bytes.len == 0 && bytes.free_ctx == NULL);
        }
    }

    ovc_bytes_adopt_abi(&bytes, NULL, 0);
    assert(bytes.data == NULL && bytes.len == 0);
    assert(ovc_bytes_owner_is_abi(&bytes));
    ovstorage_bytes_destroy(&bytes);
    assert(bytes.data == NULL && bytes.len == 0 && bytes.free_ctx == NULL);
    ovstorage_bytes_destroy(&bytes);
}

typedef struct Completion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    int done;
    int had_error;
    uint64_t status_callback_ns;
    OvStorage_Status status;
    OvStorage_Info *info;
    OvStorage_Bytes bytes;
    /* ovstorage_read_into: how many bytes landed in the caller's buffer. */
    size_t bytes_written;
    /* Streamed listing: entries are borrowed for one fire each, so the
     * count and the first address are what survive the stream. */
    size_t listed;
    char first_listed[512];
    char error_message[512];
} Completion;

static void completion_clear_outputs(Completion *completion)
{
    ovstorage_info_destroy(completion->info);
    completion->info = NULL;
    ovstorage_bytes_destroy(&completion->bytes);
    completion->listed = 0;
    completion->first_listed[0] = '\0';
}

static int completion_init(Completion *completion)
{
    int result;

    memset(completion, 0, sizeof(*completion));
    result = pthread_mutex_init(&completion->mutex, NULL);
    if (result != 0) {
        fprintf(stderr, "pthread_mutex_init failed: %s\n", strerror(result));
        return 0;
    }
    result = pthread_cond_init(&completion->changed, NULL);
    if (result != 0) {
        fprintf(stderr, "pthread_cond_init failed: %s\n", strerror(result));
        (void)pthread_mutex_destroy(&completion->mutex);
        return 0;
    }
    return 1;
}

static void completion_prepare(Completion *completion)
{
    (void)pthread_mutex_lock(&completion->mutex);
    completion_clear_outputs(completion);
    completion->done = 0;
    completion->had_error = 0;
    completion->status_callback_ns = 0;
    completion->bytes_written = 0;
    completion->status = OvStorage_Status_Internal;
    completion->error_message[0] = '\0';
    (void)pthread_mutex_unlock(&completion->mutex);
}

static void completion_copy_error(Completion *completion,
                                  const OvStorage_Error *error)
{
    completion->had_error = error != NULL;
    if (error != NULL && error->message != NULL) {
        (void)snprintf(completion->error_message,
                       sizeof(completion->error_message),
                       "%s",
                       error->message);
    } else {
        completion->error_message[0] = '\0';
    }
}

static void completion_signal(Completion *completion)
{
    completion->done = 1;
    (void)pthread_cond_signal(&completion->changed);
    (void)pthread_mutex_unlock(&completion->mutex);
}

static void on_info(OvStorage_Status status,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Completion *completion = (Completion *)user_data;

    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = status;
    completion->info = info;
    completion_copy_error(completion, error);
    completion_signal(completion);
}

static void on_read(OvStorage_Status status,
                    OvStorage_Bytes bytes,
                    OvStorage_Info *info,
                    const OvStorage_Error *error,
                    void *user_data)
{
    Completion *completion = (Completion *)user_data;

    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = status;
    completion->bytes = bytes;
    completion->info = info;
    completion_copy_error(completion, error);
    completion_signal(completion);
}

static void on_read_into(OvStorage_Status status,
                         size_t bytes_written,
                         OvStorage_Info *info,
                         const OvStorage_Error *error,
                         void *user_data)
{
    Completion *completion = (Completion *)user_data;

    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = status;
    completion->bytes_written = bytes_written;
    completion->info = info;
    completion_copy_error(completion, error);
    completion_signal(completion);
}

/* `ovstorage_read_local_file` is the host entry point onto the backend's
 * materialize slot.  The delegate is destroyed here rather than parked on
 * the Completion: these assertions only read `status`, and on the refusal
 * paths the delegate is NULL anyway. */
static void on_local_file(OvStorage_Status status,
                          OvStorage_LocalDelegate *delegate,
                          const OvStorage_Error *error,
                          void *user_data)
{
    Completion *completion = (Completion *)user_data;

    ovstorage_local_delegate_destroy(delegate);
    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = status;
    completion_copy_error(completion, error);
    completion_signal(completion);
}

/* One fire per listed entry, then the terminal fire. The entry is borrowed:
 * anything kept past the callback is copied here. */
static void on_list_entry(const OvStorage_Info *entry,
                          const OvStorage_Error *error,
                          bool done,
                          void *user_data)
{
    Completion *completion = (Completion *)user_data;

    if (!done) {
        (void)pthread_mutex_lock(&completion->mutex);
        if (completion->listed == 0 && entry != NULL &&
            entry->address != NULL) {
            snprintf(completion->first_listed,
                     sizeof(completion->first_listed),
                     "%s",
                     entry->address);
        }
        ++completion->listed;
        (void)pthread_mutex_unlock(&completion->mutex);
        return;
    }
    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = error == NULL ? OvStorage_Status_Ok : error->code;
    completion_copy_error(completion, error);
    completion_signal(completion);
}

static void on_status(OvStorage_Status status,
                      const OvStorage_Error *error,
                      void *user_data)
{
    Completion *completion = (Completion *)user_data;
    uint64_t callback_ns = ovc_monotonic_ns();

    (void)pthread_mutex_lock(&completion->mutex);
    completion->status_callback_ns = callback_ns;
    completion->status = status;
    completion_copy_error(completion, error);
    completion_signal(completion);
}

static void on_connection(OvStorage_Status status,
                          OvStorage_Connection *connection,
                          const OvStorage_Error *error,
                          void *user_data)
{
    Completion *completion = (Completion *)user_data;

    ovstorage_connection_destroy(connection);
    (void)pthread_mutex_lock(&completion->mutex);
    completion->status = status;
    completion_copy_error(completion, error);
    completion_signal(completion);
}

/* Accumulates ovstorage_read_stream fires: every chunk is appended and the
 * exactly-once done=true terminal releases the waiter.  Fires arriving after
 * the terminal are counted so the frozen single-terminal contract is pinned. */
typedef struct StreamCompletion {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    uint8_t *data;
    size_t len;
    int done_count;
    int fires_after_done;
    int had_error;
    int append_failed;
    OvStorage_Status error_status;
} StreamCompletion;

static int stream_completion_init(StreamCompletion *stream)
{
    int result;

    memset(stream, 0, sizeof(*stream));
    result = pthread_mutex_init(&stream->mutex, NULL);
    if (result != 0) {
        fprintf(stderr, "pthread_mutex_init failed: %s\n", strerror(result));
        return 0;
    }
    result = pthread_cond_init(&stream->changed, NULL);
    if (result != 0) {
        fprintf(stderr, "pthread_cond_init failed: %s\n", strerror(result));
        (void)pthread_mutex_destroy(&stream->mutex);
        return 0;
    }
    return 1;
}

static void stream_completion_prepare(StreamCompletion *stream)
{
    (void)pthread_mutex_lock(&stream->mutex);
    free(stream->data);
    stream->data = NULL;
    stream->len = 0;
    stream->done_count = 0;
    stream->fires_after_done = 0;
    stream->had_error = 0;
    stream->append_failed = 0;
    stream->error_status = OvStorage_Status_Ok;
    (void)pthread_mutex_unlock(&stream->mutex);
}

static void on_stream(OvStorage_Bytes chunk,
                      const OvStorage_Error *error,
                      bool done,
                      void *user_data)
{
    StreamCompletion *stream = (StreamCompletion *)user_data;

    (void)pthread_mutex_lock(&stream->mutex);
    if (stream->done_count > 0) {
        ++stream->fires_after_done;
    }
    if (error != NULL) {
        stream->had_error = 1;
        stream->error_status = error->code;
    }
    if (chunk.data != NULL && chunk.len > 0) {
        uint8_t *grown =
            (uint8_t *)realloc(stream->data, stream->len + chunk.len);

        if (grown == NULL) {
            stream->append_failed = 1;
        } else {
            memcpy(grown + stream->len, chunk.data, chunk.len);
            stream->data = grown;
            stream->len += chunk.len;
        }
    }
    if (done) {
        ++stream->done_count;
        (void)pthread_cond_signal(&stream->changed);
    }
    (void)pthread_mutex_unlock(&stream->mutex);
    ovstorage_bytes_destroy(&chunk);
}

static void stream_completion_wait(StreamCompletion *stream)
{
    (void)pthread_mutex_lock(&stream->mutex);
    while (stream->done_count == 0) {
        (void)pthread_cond_wait(&stream->changed, &stream->mutex);
    }
    (void)pthread_mutex_unlock(&stream->mutex);
}

static void stream_completion_destroy(StreamCompletion *stream)
{
    free(stream->data);
    stream->data = NULL;
    (void)pthread_cond_destroy(&stream->changed);
    (void)pthread_mutex_destroy(&stream->mutex);
}

static void completion_wait(Completion *completion)
{
    (void)pthread_mutex_lock(&completion->mutex);
    while (!completion->done) {
        (void)pthread_cond_wait(&completion->changed, &completion->mutex);
    }
    (void)pthread_mutex_unlock(&completion->mutex);
}

static int completion_succeeded(const char *operation,
                                const Completion *completion)
{
    if (completion->status == OvStorage_Status_Ok &&
        !completion->had_error) {
        return 1;
    }

    fprintf(stderr,
            "%s failed with status %d%s%s\n",
            operation,
            (int)completion->status,
            completion->error_message[0] == '\0' ? "" : ": ",
            completion->error_message);
    return 0;
}

static void completion_destroy(Completion *completion)
{
    completion_clear_outputs(completion);
    (void)pthread_cond_destroy(&completion->changed);
    (void)pthread_mutex_destroy(&completion->mutex);
}

static int status_succeeded(const char *operation,
                            OvStorage_Status status,
                            const OvStorage_Error *error)
{
    if (status == OvStorage_Status_Ok) {
        return 1;
    }

    fprintf(stderr,
            "%s failed with status %d%s%s\n",
            operation,
            (int)status,
            error == NULL || error->message == NULL ? "" : ": ",
            error == NULL || error->message == NULL ? "" : error->message);
    return 0;
}

/* Stat `address` and require exactly `expected` (used for both Ok and the
 * NotFound pins after delete/rename and under a regular-file parent). */
static int stat_status_is(OvStorage_LayerHandle *layer,
                          Completion *completion,
                          const char *address,
                          OvStorage_Status expected,
                          const char *label)
{
    OvStorage_StatOptions options = {0};

    completion_prepare(completion);
    ovstorage_stat(layer, address, &options, NULL, on_info, completion);
    completion_wait(completion);
    if (completion->status != expected) {
        fprintf(stderr,
                "%s returned status %d instead of %d\n",
                label,
                (int)completion->status,
                (int)expected);
        return 0;
    }
    return 1;
}

static int read_equals(OvStorage_LayerHandle *layer,
                       Completion *completion,
                       const char *address,
                       const uint8_t *payload,
                       size_t payload_len,
                       const char *label)
{
    OvStorage_ReadOptions options = {0};

    completion_prepare(completion);
    ovstorage_read_bytes(layer, address, &options, NULL, on_read, completion);
    completion_wait(completion);
    if (!completion_succeeded(label, completion)) {
        return 0;
    }
    if (completion->bytes.len != payload_len ||
        completion->bytes.data == NULL ||
        memcmp(completion->bytes.data, payload, payload_len) != 0) {
        fprintf(stderr, "%s returned unexpected data\n", label);
        return 0;
    }
    return 1;
}

static int auth_bytes_equal(const OvStoragePlugin_Bytes *actual,
                            const uint8_t *expected,
                            size_t expected_len)
{
    return actual->len == expected_len && actual->ptr != NULL &&
           (expected_len == 0 ||
            memcmp(actual->ptr, expected, expected_len) == 0);
}

static int auth_str_equal(const OvStoragePlugin_Str *actual,
                          const char *expected,
                          size_t expected_len)
{
    return actual->len == expected_len && actual->ptr != NULL &&
           (expected_len == 0 ||
            memcmp(actual->ptr, expected, expected_len) == 0);
}

static OvStoragePlugin_AuthCredential *auth_decode_success(
    const char *label,
    const uint8_t *bytes,
    size_t len)
{
    OvStoragePlugin_AuthCredential *credential =
        (OvStoragePlugin_AuthCredential *)(uintptr_t)1u;
    OvStoragePlugin_Error *error = (OvStoragePlugin_Error *)(uintptr_t)2u;
    OvStoragePlugin_FfiStatus status;

    status = ovstorage_plugin_auth_credential_decode(
        bytes, len, &credential, &error);
    if (status != OvStoragePlugin_FFI_STATUS_OK || credential == NULL ||
        credential == (OvStoragePlugin_AuthCredential *)(uintptr_t)1u ||
        error != NULL) {
        fprintf(stderr, "%s did not decode successfully\n", label);
        if (credential !=
            (OvStoragePlugin_AuthCredential *)(uintptr_t)1u) {
            ovstorage_plugin_auth_credential_free(credential);
        }
        if (error != (OvStoragePlugin_Error *)(uintptr_t)2u) {
            ovstorage_plugin_error_free(error);
        }
        return NULL;
    }
    if (credential->struct_size != sizeof(*credential)) {
        fprintf(stderr, "%s returned the wrong struct_size\n", label);
        ovstorage_plugin_auth_credential_free(credential);
        return NULL;
    }
    return credential;
}

static int auth_decode_failure(const char *label,
                               const uint8_t *bytes,
                               size_t len,
                               OvStoragePlugin_ErrorCode expected_code,
                               const char *expected_message)
{
    OvStoragePlugin_AuthCredential *credential =
        (OvStoragePlugin_AuthCredential *)(uintptr_t)1u;
    OvStoragePlugin_Error *error = (OvStoragePlugin_Error *)(uintptr_t)2u;
    OvStoragePlugin_FfiStatus status;
    size_t expected_len = strlen(expected_message);
    int matches;

    status = ovstorage_plugin_auth_credential_decode(
        bytes, len, &credential, &error);
    matches = status == OvStoragePlugin_FFI_STATUS_ERR &&
              credential == NULL && error != NULL &&
              error != (OvStoragePlugin_Error *)(uintptr_t)2u &&
              error->code == (uint32_t)expected_code &&
              error->message_len == expected_len &&
              error->message_ptr != NULL &&
              memcmp(error->message_ptr, expected_message, expected_len) == 0;
    if (!matches) {
        fprintf(stderr, "%s returned the wrong decode error\n", label);
    }
    if (credential != (OvStoragePlugin_AuthCredential *)(uintptr_t)1u) {
        ovstorage_plugin_auth_credential_free(credential);
    }
    if (error != (OvStoragePlugin_Error *)(uintptr_t)2u) {
        ovstorage_plugin_error_free(error);
    }
    return matches;
}

int ovstorage_c_source_auth_credential_contract(void)
{
    static const uint8_t tcp[] = {
        2,
        2, 0, 0, 0, 'A', 'B',
        OVSTORAGE_AUTH_CREDENTIAL_TRANSPORT_TCP,
        3, 0, 0, 0, 'h', ':', '1',
        2, 0, 0, 0, 0xde, 0xad,
        0, 0, 0, 0,
    };
    static const uint8_t uds[] = {
        2,
        0, 0, 0, 0,
        OVSTORAGE_AUTH_CREDENTIAL_TRANSPORT_UDS,
        7, 0, 0, 0,
        8, 0, 0, 0,
        0xfe, 0xff, 0xff, 0xff,
        0, 0, 0, 0,
    };
    static const uint8_t named_pipe[] = {
        2,
        0, 0, 0, 0,
        OVSTORAGE_AUTH_CREDENTIAL_TRANSPORT_NAMED_PIPE,
        3, 0, 0, 0, 'S', '-', '1',
        5, 0, 0, 0,
        0, 0, 0, 0,
    };
    static const uint8_t legacy[] = {
        1,
        0, 0, 0, 0,
        OVSTORAGE_AUTH_CREDENTIAL_TRANSPORT_UDS,
        7, 0, 0, 0,
        8, 0, 0, 0,
        9, 0, 0, 0,
    };
    static const uint8_t forwarded[] = {
        2,
        0, 0, 0, 0,
        OVSTORAGE_AUTH_CREDENTIAL_TRANSPORT_TCP,
        3, 0, 0, 0, 'h', ':', '1',
        0, 0, 0, 0,
        2, 0, 0, 0,
        3, 0, 0, 0, 'x', '-', 'u',
        5, 0, 0, 0, 'a', 'l', 'i', 'c', 'e',
        3, 0, 0, 0, 'x', '-', 't',
        3, 0, 0, 0, 'a', 'r', 't',
    };
    static const uint8_t unsupported[] = {
        99, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    };
    static const uint8_t truncated[] = {
        2,
        0, 0, 0, 0,
        OVSTORAGE_AUTH_CREDENTIAL_TRANSPORT_UDS,
        1, 0, 0, 0,
        2, 0, 0, 0,
        3, 0, 0, 0,
        0, 0,
    };
    static const uint8_t bad_tag[] = {1, 0, 0, 0, 0, 7};
    static const uint8_t bad_utf8[] = {
        1, 0, 0, 0, 0,
        OVSTORAGE_AUTH_CREDENTIAL_TRANSPORT_TCP,
        1, 0, 0, 0, 0xff,
    };
    static const uint8_t trailing[] = {
        1,
        0, 0, 0, 0,
        OVSTORAGE_AUTH_CREDENTIAL_TRANSPORT_UDS,
        1, 0, 0, 0,
        2, 0, 0, 0,
        3, 0, 0, 0,
        0xde,
    };
    static const uint8_t bearer[] = {'A', 'B'};
    static const uint8_t cert[] = {0xde, 0xad};
    OvStoragePlugin_AuthCredential *credential;

    credential = auth_decode_success("golden Tcp credential",
                                     tcp,
                                     sizeof(tcp));
    if (credential == NULL || !credential->bearer.present ||
        !auth_bytes_equal(&credential->bearer.value,
                          bearer,
                          sizeof(bearer)) ||
        credential->transport.tag !=
            OvStoragePlugin_AuthCredentialTransportTag_Tcp ||
        !auth_str_equal(&credential->transport.tcp.peer_addr, "h:1", 3) ||
        !credential->transport.tcp.tls_client_cert.present ||
        !auth_bytes_equal(&credential->transport.tcp.tls_client_cert.value,
                          cert,
                          sizeof(cert)) ||
        credential->forwarded_headers.len != 0 ||
        credential->forwarded_headers.ptr == NULL) {
        fprintf(stderr, "golden Tcp credential fields differ\n");
        ovstorage_plugin_auth_credential_free(credential);
        return 1;
    }
    ovstorage_plugin_auth_credential_free(credential);

    credential = auth_decode_success("golden Uds credential",
                                     uds,
                                     sizeof(uds));
    if (credential == NULL || credential->bearer.present ||
        credential->transport.tag !=
            OvStoragePlugin_AuthCredentialTransportTag_Uds ||
        credential->transport.uds.uid != 7 ||
        credential->transport.uds.gid != 8 ||
        credential->transport.uds.pid != -2 ||
        credential->forwarded_headers.len != 0 ||
        credential->forwarded_headers.ptr == NULL) {
        fprintf(stderr, "golden Uds credential fields differ\n");
        ovstorage_plugin_auth_credential_free(credential);
        return 2;
    }
    ovstorage_plugin_auth_credential_free(credential);

    credential = auth_decode_success("golden NamedPipe credential",
                                     named_pipe,
                                     sizeof(named_pipe));
    if (credential == NULL || credential->bearer.present ||
        credential->transport.tag !=
            OvStoragePlugin_AuthCredentialTransportTag_NamedPipe ||
        !auth_str_equal(&credential->transport.named_pipe.sid, "S-1", 3) ||
        credential->transport.named_pipe.pid != 5 ||
        credential->forwarded_headers.len != 0 ||
        credential->forwarded_headers.ptr == NULL) {
        fprintf(stderr, "golden NamedPipe credential fields differ\n");
        ovstorage_plugin_auth_credential_free(credential);
        return 3;
    }
    ovstorage_plugin_auth_credential_free(credential);

    credential = auth_decode_success("legacy v1 credential",
                                     legacy,
                                     sizeof(legacy));
    if (credential == NULL || credential->transport.tag !=
                                  OvStoragePlugin_AuthCredentialTransportTag_Uds ||
        credential->transport.uds.uid != 7 ||
        credential->transport.uds.gid != 8 ||
        credential->transport.uds.pid != 9 ||
        credential->forwarded_headers.len != 0 ||
        credential->forwarded_headers.ptr == NULL) {
        fprintf(stderr, "legacy v1 credential fields differ\n");
        ovstorage_plugin_auth_credential_free(credential);
        return 4;
    }
    ovstorage_plugin_auth_credential_free(credential);

    credential = auth_decode_success("forwarded-header credential",
                                     forwarded,
                                     sizeof(forwarded));
    if (credential == NULL || credential->forwarded_headers.len != 2 ||
        !auth_str_equal(&credential->forwarded_headers.ptr[0].name,
                        "x-u",
                        3) ||
        !auth_str_equal(&credential->forwarded_headers.ptr[0].value,
                        "alice",
                        5) ||
        !auth_str_equal(&credential->forwarded_headers.ptr[1].name,
                        "x-t",
                        3) ||
        !auth_str_equal(&credential->forwarded_headers.ptr[1].value,
                        "art",
                        3)) {
        fprintf(stderr, "forwarded-header credential fields differ\n");
        ovstorage_plugin_auth_credential_free(credential);
        return 5;
    }
    ovstorage_plugin_auth_credential_free(credential);

    if (!auth_decode_failure(
            "unsupported version",
            unsupported,
            sizeof(unsupported),
            OvStoragePlugin_ErrorCode_IncompatibleType,
            "AuthCredential decode failed: unsupported wire version") ||
        !auth_decode_failure(
            "truncated credential",
            truncated,
            sizeof(truncated),
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "AuthCredential decode failed: truncated buffer") ||
        !auth_decode_failure(
            "bad transport tag",
            bad_tag,
            sizeof(bad_tag),
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "AuthCredential decode failed: bad transport tag") ||
        !auth_decode_failure(
            "bad UTF-8",
            bad_utf8,
            sizeof(bad_utf8),
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "AuthCredential decode failed: invalid utf-8 in string field") ||
        !auth_decode_failure(
            "trailing data",
            trailing,
            sizeof(trailing),
            OvStoragePlugin_ErrorCode_InvalidArgument,
            "AuthCredential decode failed: trailing data after credential")) {
        return 6;
    }

    ovstorage_plugin_auth_credential_free(NULL);
    return 0;
}

int ovstorage_c_source_roundtrip_c(void)
{
    static const uint8_t payload[] = "ovstorage pure-C cc-test round trip";
    char directory_storage[OVC_TEMP_DIR_PATH_MAX];
    char root_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char object_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char child_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char renamed_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char copied_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char capped_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    /* Worst case, every byte of the URL path escapes to three, plus the
     * leading separator Win32 drive paths take. */
    char encoded_directory[3 * (OVC_TEMP_DIR_PATH_MAX + 2) + 8];
    char native_object[512];
    char native_renamed[512];
    char native_copied[512];
    char native_capped[512];
    char read_etag[512];
    const size_t capped_len = 64 * 1024 + 1000;
    uint8_t *capped_payload = NULL;
    char config_toml[3 * OVC_TEMP_DIR_PATH_MAX + 512];
    OvStorage_Registry *registry = NULL;
    OvStorage_StackConfig *config = NULL;
    OvStorage_ConnectionRequest *request = NULL;
    OvStorage_ConfigValue *root_value = NULL;
    OvStorage_LayerHandle *layer = NULL;
    OvStorage_Error error = {0};
    OvStorage_StackBuildOptions build_options = {0};
    OvStorage_WriteOptions write_options = {0};
    OvStorage_StatOptions stat_options = {0};
    OvStorage_ReadOptions read_options = {0};
    OvStorage_ListOptions list_options = {0};
    Completion completion;
    StreamCompletion stream;
    const char *listed_address;
    char *directory = NULL;
    int completion_initialized = 0;
    int stream_initialized = 0;
    int paths_initialized = 0;
    int exit_code = EXIT_FAILURE;
    int written;

    test_bytes_ownership();

    if (ovc_temp_dir_create("ovstorage-c-source-cc-test-c",
                            directory_storage,
                            sizeof(directory_storage)) != 0) {
        fprintf(stderr,
                "creating a temporary directory failed: %s\n",
                strerror(errno));
        goto cleanup;
    }
    directory = directory_storage;

    if (test_file_url_path(directory,
                           encoded_directory,
                           sizeof(encoded_directory)) != 0) {
        fprintf(stderr, "temporary URL directory is too long\n");
        goto cleanup;
    }
    written = snprintf(root_address,
                       sizeof(root_address),
                       "file://%s/",
                       encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(root_address)) {
        fprintf(stderr, "temporary root address is too long\n");
        goto cleanup;
    }
    written = snprintf(object_address,
                       sizeof(object_address),
                       "file://%s/c-roundtrip.bin",
                       encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(object_address)) {
        fprintf(stderr, "temporary object address is too long\n");
        goto cleanup;
    }
    written = snprintf(child_address,
                       sizeof(child_address),
                       "file://%s/c-roundtrip.bin/child",
                       encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(child_address)) {
        fprintf(stderr, "temporary child address is too long\n");
        goto cleanup;
    }
    written = snprintf(renamed_address,
                       sizeof(renamed_address),
                       "file://%s/c-renamed.bin",
                       encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(renamed_address)) {
        fprintf(stderr, "temporary renamed address is too long\n");
        goto cleanup;
    }
    written = snprintf(copied_address,
                       sizeof(copied_address),
                       "file://%s/c-copied.bin",
                       encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(copied_address)) {
        fprintf(stderr, "temporary copied address is too long\n");
        goto cleanup;
    }
    written = snprintf(native_object,
                       sizeof(native_object),
                       "%s/c-roundtrip.bin",
                       directory);
    if (written < 0 || (size_t)written >= sizeof(native_object)) {
        fprintf(stderr, "temporary object path is too long\n");
        goto cleanup;
    }
    written = snprintf(native_renamed,
                       sizeof(native_renamed),
                       "%s/c-renamed.bin",
                       directory);
    if (written < 0 || (size_t)written >= sizeof(native_renamed)) {
        fprintf(stderr, "temporary renamed path is too long\n");
        goto cleanup;
    }
    written = snprintf(native_copied,
                       sizeof(native_copied),
                       "%s/c-copied.bin",
                       directory);
    if (written < 0 || (size_t)written >= sizeof(native_copied)) {
        fprintf(stderr, "temporary copied path is too long\n");
        goto cleanup;
    }
    written = snprintf(capped_address,
                       sizeof(capped_address),
                       "file://%s/c-capped.bin",
                       encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(capped_address)) {
        fprintf(stderr, "temporary capped object address is too long\n");
        goto cleanup;
    }
    written = snprintf(native_capped,
                       sizeof(native_capped),
                       "%s/c-capped.bin",
                       directory);
    if (written < 0 || (size_t)written >= sizeof(native_capped)) {
        fprintf(stderr, "temporary capped object path is too long\n");
        goto cleanup;
    }
    paths_initialized = 1;

    if (!completion_init(&completion)) {
        goto cleanup;
    }
    completion_initialized = 1;
    if (!stream_completion_init(&stream)) {
        goto cleanup;
    }
    stream_initialized = 1;

    written = snprintf(config_toml,
                       sizeof(config_toml),
                       "[ovstorage]\n"
                       "root = \"files\"\n"
                       "[ovstorage.layers.files]\n"
                       "kind = \"file\"\n"
                       "[[ovstorage.connections]]\n"
                       "target = \"files\"\n"
                       "backend_kind = \"file\"\n"
                       "config = { root = \"%s\" }\n",
                       root_address);
    if (written < 0 || (size_t)written >= sizeof(config_toml)) {
        fprintf(stderr, "config-driven Stack TOML is too long\n");
        goto cleanup;
    }

    registry = ovstorage_registry_create();
    if (registry == NULL) {
        fprintf(stderr, "failed to create the registry\n");
        goto cleanup;
    }
    if (!status_succeeded(
            "StackConfig::from_toml_str",
            ovstorage_stack_config_from_toml_str(config_toml,
                                                  &config,
                                                  &error),
            &error)) {
        goto cleanup;
    }
    /* No plugin is loaded or registered: config-driven success proves that a
     * fresh registry resolves the seeded built-in file factory. */
    if (!status_succeeded(
            "stack_build_from_config",
            ovstorage_stack_build_from_config(config,
                                               registry,
                                               &build_options,
                                               &layer,
                                               &error),
            &error)) {
        goto cleanup;
    }
    ovstorage_stack_config_destroy(config);
    config = NULL;
    if (layer == NULL) {
        fprintf(stderr,
                "stack_build_from_config returned no root Layer handle\n");
        goto cleanup;
    }

    completion_prepare(&completion);
    ovstorage_write(layer,
                    object_address,
                    payload,
                    sizeof(payload) - 1,
                    &write_options,
                    NULL,
                    on_info,
                    &completion);
    completion_wait(&completion);
    if (!completion_succeeded("write", &completion)) {
        goto cleanup;
    }
    if (completion.info == NULL ||
        !completion.info->has_size ||
        completion.info->size != sizeof(payload) - 1) {
        fprintf(stderr, "write returned unexpected object metadata\n");
        goto cleanup;
    }

    /* Create-only onto the existing object must report AlreadyExists, the
     * same precondition code the Rust file backend returns. */
    write_options.no_overwrite = true;
    completion_prepare(&completion);
    ovstorage_write(layer,
                    object_address,
                    payload,
                    sizeof(payload) - 1,
                    &write_options,
                    NULL,
                    on_info,
                    &completion);
    completion_wait(&completion);
    write_options.no_overwrite = false;
    if (completion.status != OvStorage_Status_AlreadyExists) {
        fprintf(stderr,
                "create-only write onto an existing object returned status "
                "%d instead of AlreadyExists\n",
                (int)completion.status);
        goto cleanup;
    }

    completion_prepare(&completion);
    ovstorage_stat(layer,
                   object_address,
                   &stat_options,
                   NULL,
                   on_info,
                   &completion);
    completion_wait(&completion);
    if (!completion_succeeded("stat", &completion)) {
        goto cleanup;
    }
    if (completion.info == NULL ||
        !completion.info->has_size ||
        completion.info->size != sizeof(payload) - 1) {
        fprintf(stderr, "stat returned unexpected object metadata\n");
        goto cleanup;
    }
    if (completion.info->etag == NULL) {
        fprintf(stderr, "stat of the read object reported no etag\n");
        goto cleanup;
    }
    written = snprintf(read_etag, sizeof(read_etag), "%s", completion.info->etag);
    if (written <= 0 || (size_t)written >= sizeof(read_etag)) {
        fprintf(stderr, "read object etag is empty or too long\n");
        goto cleanup;
    }

    completion_prepare(&completion);
    ovstorage_get_latest_version(layer,
                                 object_address,
                                 &read_options,
                                 NULL,
                                 on_info,
                                 &completion);
    completion_wait(&completion);
    if (!completion_succeeded("get_latest_version", &completion)) {
        goto cleanup;
    }
    if (completion.info == NULL ||
        !completion.info->has_size ||
        completion.info->size != sizeof(payload) - 1) {
        fprintf(stderr,
                "get_latest_version returned unexpected object metadata\n");
        goto cleanup;
    }

    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (!completion_succeeded("read_bytes", &completion)) {
        goto cleanup;
    }
    if (completion.info == NULL ||
        completion.bytes.len != sizeof(payload) - 1 ||
        completion.bytes.data == NULL ||
        memcmp(completion.bytes.data, payload, sizeof(payload) - 1) != 0) {
        fprintf(stderr, "read_bytes returned unexpected data\n");
        goto cleanup;
    }

    read_options.if_match_etag = read_etag;
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (!completion_succeeded("read with a matching if_match_etag", &completion)) {
        goto cleanup;
    }
    if (completion.bytes.len != sizeof(payload) - 1 ||
        completion.bytes.data == NULL ||
        memcmp(completion.bytes.data, payload, sizeof(payload) - 1) != 0) {
        fprintf(stderr,
                "read with a matching if_match_etag returned unexpected data\n");
        goto cleanup;
    }

    read_options.if_match_etag = "stale-etag";
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_PreconditionFailed) {
        fprintf(stderr,
                "read with a stale if_match_etag returned status %d "
                "instead of PreconditionFailed\n",
                (int)completion.status);
        goto cleanup;
    }

    read_options.if_match_etag = "";
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_InvalidArgument) {
        fprintf(stderr,
                "read with an empty if_match_etag returned status %d "
                "instead of InvalidArgument\n",
                (int)completion.status);
        goto cleanup;
    }

    read_options.if_match_etag = NULL;

    read_options.has_max_bytes = true;
    read_options.max_bytes = sizeof(payload) - 2;
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_ReadCapExceeded ||
        !completion.had_error || completion.bytes.len != 0 ||
        completion.bytes.data != NULL || completion.info != NULL) {
        fprintf(stderr,
                "read_bytes over max_bytes: status %d; "
                "expected ReadCapExceeded with an error and no output\n",
                (int)completion.status);
        goto cleanup;
    }

    read_options.max_bytes = sizeof(payload) - 1;
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (!completion_succeeded("read_bytes at max_bytes", &completion)) {
        goto cleanup;
    }
    if (completion.bytes.len != sizeof(payload) - 1 ||
        completion.bytes.data == NULL ||
        memcmp(completion.bytes.data, payload, sizeof(payload) - 1) != 0) {
        fprintf(stderr, "read_bytes at max_bytes returned unexpected data\n");
        goto cleanup;
    }

    read_options.has_max_bytes = false;
    read_options.max_bytes = 1;
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (!completion_succeeded("read_bytes with the cap flag off", &completion)) {
        goto cleanup;
    }
    if (completion.bytes.len != sizeof(payload) - 1 ||
        completion.bytes.data == NULL ||
        memcmp(completion.bytes.data, payload, sizeof(payload) - 1) != 0) {
        fprintf(stderr,
                "read_bytes with the cap flag off returned unexpected data\n");
        goto cleanup;
    }

    read_options.has_max_bytes = true;
    read_options.has_range = true;
    read_options.range_start = 10;
    read_options.has_range_end = true;
    read_options.range_end_inclusive = 14;
    read_options.max_bytes = 5;
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (!completion_succeeded("ranged read_bytes at max_bytes", &completion)) {
        goto cleanup;
    }
    if (completion.bytes.len != 5 || completion.bytes.data == NULL ||
        memcmp(completion.bytes.data, payload + 10, 5) != 0) {
        fprintf(stderr, "ranged read_bytes at max_bytes returned unexpected data\n");
        goto cleanup;
    }

    read_options.max_bytes = 4;
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         object_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_ReadCapExceeded ||
        !completion.had_error || completion.bytes.len != 0 ||
        completion.bytes.data != NULL || completion.info != NULL) {
        fprintf(stderr,
                "ranged read_bytes over max_bytes: status %d; "
                "expected ReadCapExceeded with an error and no output\n",
                (int)completion.status);
        goto cleanup;
    }

    stream_completion_prepare(&stream);
    ovstorage_read_stream(layer,
                          object_address,
                          &read_options,
                          NULL,
                          on_stream,
                          &stream);
    stream_completion_wait(&stream);
    if (stream.done_count != 1 || stream.fires_after_done != 0 ||
        !stream.had_error || stream.append_failed ||
        stream.error_status != OvStorage_Status_ReadCapExceeded ||
        stream.len != 0) {
        fprintf(stderr,
                "ranged read_stream over max_bytes did not return one "
                "ReadCapExceeded terminal with no data\n");
        goto cleanup;
    }

    /* Whole-object file reads use a local delegate with 64 KiB chunks. */
    capped_payload = (uint8_t *)malloc(capped_len);
    if (capped_payload == NULL) {
        fprintf(stderr, "allocating the capped stream payload failed\n");
        goto cleanup;
    }
    for (size_t index = 0; index < capped_len; ++index) {
        capped_payload[index] = (uint8_t)(index % 251);
    }
    completion_prepare(&completion);
    ovstorage_write(layer,
                    capped_address,
                    capped_payload,
                    capped_len,
                    &write_options,
                    NULL,
                    on_info,
                    &completion);
    completion_wait(&completion);
    if (!completion_succeeded("write of the capped stream object", &completion)) {
        goto cleanup;
    }

    read_options = (OvStorage_ReadOptions){0};
    read_options.has_max_bytes = true;
    read_options.max_bytes = 64 * 1024 + 10;
    stream_completion_prepare(&stream);
    ovstorage_read_stream(layer,
                          capped_address,
                          &read_options,
                          NULL,
                          on_stream,
                          &stream);
    stream_completion_wait(&stream);
    if (stream.done_count != 1 || stream.fires_after_done != 0 ||
        !stream.had_error || stream.append_failed ||
        stream.error_status != OvStorage_Status_ReadCapExceeded) {
        fprintf(stderr,
                "read_stream crossing max_bytes did not return exactly one "
                "ReadCapExceeded terminal\n");
        goto cleanup;
    }
    if (stream.len != 64 * 1024 || stream.data == NULL ||
        memcmp(stream.data, capped_payload, 64 * 1024) != 0) {
        fprintf(stderr,
                "read_stream crossing max_bytes did not retain only the "
                "first complete chunk\n");
        goto cleanup;
    }

    read_options.max_bytes = capped_len;
    stream_completion_prepare(&stream);
    ovstorage_read_stream(layer,
                          capped_address,
                          &read_options,
                          NULL,
                          on_stream,
                          &stream);
    stream_completion_wait(&stream);
    if (stream.done_count != 1 || stream.fires_after_done != 0 ||
        stream.had_error || stream.append_failed) {
        fprintf(stderr,
                "read_stream at max_bytes did not return exactly one "
                "successful terminal\n");
        goto cleanup;
    }
    if (stream.len != capped_len || stream.data == NULL ||
        memcmp(stream.data, capped_payload, capped_len) != 0) {
        fprintf(stderr, "read_stream at max_bytes returned unexpected data\n");
        goto cleanup;
    }

    read_options.max_bytes = 64 * 1024;
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         capped_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_ReadCapExceeded ||
        !completion.had_error || completion.bytes.len != 0 ||
        completion.bytes.data != NULL || completion.info != NULL) {
        fprintf(stderr,
                "collected read_bytes crossing max_bytes: status %d; "
                "expected ReadCapExceeded with an error and no output\n",
                (int)completion.status);
        goto cleanup;
    }

    completion_prepare(&completion);
    ovstorage_delete(layer, capped_address, NULL, on_status, &completion);
    completion_wait(&completion);
    if (!completion_succeeded("delete of the capped stream object", &completion)) {
        goto cleanup;
    }
    free(capped_payload);
    capped_payload = NULL;
    read_options = (OvStorage_ReadOptions){0};

    list_options.recursive = true;
    completion_prepare(&completion);
    ovstorage_list(layer,
                   root_address,
                   &list_options,
                   NULL,
                   on_list_entry,
                   &completion);
    completion_wait(&completion);
    listed_address = completion.listed == 0 ? NULL : completion.first_listed;
    if (!completion_succeeded("list", &completion)) {
        goto cleanup;
    }
    if (completion.listed != 1 ||
        listed_address == NULL ||
        strcmp(listed_address, object_address) != 0) {
        fprintf(stderr, "list did not return the round-trip object\n");
        goto cleanup;
    }

    /* Stream-read the round-trip object: chunk bytes must accumulate to the
     * exact payload and the done=true terminal must fire exactly once. */
    stream_completion_prepare(&stream);
    ovstorage_read_stream(layer,
                          object_address,
                          &read_options,
                          NULL,
                          on_stream,
                          &stream);
    stream_completion_wait(&stream);
    if (stream.had_error || stream.append_failed) {
        fprintf(stderr, "read_stream reported an error\n");
        goto cleanup;
    }
    if (stream.done_count != 1 || stream.fires_after_done != 0) {
        fprintf(stderr,
                "read_stream fired done %d time(s) with %d fire(s) after "
                "done instead of exactly one terminal\n",
                stream.done_count,
                stream.fires_after_done);
        goto cleanup;
    }
    if (stream.len != sizeof(payload) - 1 || stream.data == NULL ||
        memcmp(stream.data, payload, sizeof(payload) - 1) != 0) {
        fprintf(stderr, "read_stream returned unexpected data\n");
        goto cleanup;
    }

    /* A child path under a regular file maps to NotFound: this pins the
     * ENOTDIR arm of the Rust backend's errno -> NotFound table. */
    if (!stat_status_is(layer,
                        &completion,
                        child_address,
                        OvStorage_Status_NotFound,
                        "stat of a child under a regular file")) {
        goto cleanup;
    }
    completion_prepare(&completion);
    ovstorage_read_bytes(layer,
                         child_address,
                         &read_options,
                         NULL,
                         on_read,
                         &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_NotFound) {
        fprintf(stderr,
                "read of a child under a regular file returned status %d "
                "instead of NotFound\n",
                (int)completion.status);
        goto cleanup;
    }

#if !defined(_WIN32)
    /* Pin the EISDIR arm separately: a write onto an EXISTING DIRECTORY
     * address publishes via rename(2), which fails with EISDIR when the
     * destination is a directory, and the errno table maps that to
     * NotFound.  A byte read of the same directory never reaches the errno
     * table — the backend's is_directory guard answers first, with the
     * InvalidArgument type mismatch the Rust reference gives — so the two
     * codes are asserted side by side here. */
    {
        char directory_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];

        written = snprintf(directory_address,
                           sizeof(directory_address),
                           "%seisdir-target/",
                           root_address);
        if (written < 0 || (size_t)written >= sizeof(directory_address)) {
            fprintf(stderr, "directory address is too long\n");
            goto cleanup;
        }
        completion_prepare(&completion);
        ovstorage_create_directory(layer,
                                   directory_address,
                                   NULL,
                                   on_info,
                                   &completion);
        completion_wait(&completion);
        if (!completion_succeeded("create_directory", &completion)) {
            goto cleanup;
        }
        completion_prepare(&completion);
        ovstorage_write(layer,
                        directory_address,
                        payload,
                        sizeof(payload) - 1,
                        &write_options,
                        NULL,
                        on_info,
                        &completion);
        completion_wait(&completion);
        if (completion.status != OvStorage_Status_NotFound) {
            fprintf(stderr,
                    "write onto an existing directory returned status %d "
                    "instead of NotFound (EISDIR arm)\n",
                    (int)completion.status);
            goto cleanup;
        }
        completion_prepare(&completion);
        ovstorage_read_bytes(layer,
                             directory_address,
                             &read_options,
                             NULL,
                             on_read,
                             &completion);
        completion_wait(&completion);
        if (completion.status != OvStorage_Status_InvalidArgument) {
            fprintf(stderr,
                    "read of an existing directory returned status %d "
                    "instead of InvalidArgument\n",
                    (int)completion.status);
            goto cleanup;
        }
        /* materialize is the read's twin: it hands back a local delegate the
         * caller opens itself, so a directory must be the same type mismatch
         * and not the `!is_regular` Unsupported arm below it. */
        completion_prepare(&completion);
        ovstorage_read_local_file(layer,
                                  directory_address,
                                  &read_options,
                                  NULL,
                                  on_local_file,
                                  &completion);
        completion_wait(&completion);
        if (completion.status != OvStorage_Status_InvalidArgument) {
            fprintf(stderr,
                    "materialize of an existing directory returned status %d "
                    "instead of InvalidArgument\n",
                    (int)completion.status);
            goto cleanup;
        }
        {
            completion_prepare(&completion);
            ovstorage_delete_directory(layer,
                                       directory_address,
                                       NULL,
                                       on_status,
                                       &completion);
            completion_wait(&completion);
            if (!completion_succeeded("delete_directory", &completion)) {
                goto cleanup;
            }
        }
    }
#else
    /* The Win32 counterpart of the EISDIR arm above.  Both platforms refuse
     * to publish a write onto an existing directory, but they report the
     * refusal differently, so the expected status differs:
     * MoveFileExW(MOVEFILE_REPLACE_EXISTING) is documented not to replace a
     * directory, and it reports that refusal as ERROR_ACCESS_DENIED for
     * empty and non-empty destinations alike, which
     * ovc_win32_set_errno maps to EACCES and the errno table maps to
     * PermissionDenied.  ERROR_ACCESS_DENIED carries no "is a directory"
     * distinction on Win32, so PermissionDenied is the honest end of the
     * chain rather than an approximation of the POSIX NotFound. */
    {
        char directory_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];

        written = snprintf(directory_address,
                           sizeof(directory_address),
                           "%seisdir-target/",
                           root_address);
        if (written < 0 || (size_t)written >= sizeof(directory_address)) {
            fprintf(stderr, "directory address is too long\n");
            goto cleanup;
        }
        completion_prepare(&completion);
        ovstorage_create_directory(layer,
                                   directory_address,
                                   NULL,
                                   on_info,
                                   &completion);
        completion_wait(&completion);
        if (!completion_succeeded("create_directory", &completion)) {
            goto cleanup;
        }
        completion_prepare(&completion);
        ovstorage_write(layer,
                        directory_address,
                        payload,
                        sizeof(payload) - 1,
                        &write_options,
                        NULL,
                        on_info,
                        &completion);
        completion_wait(&completion);
        if (completion.status != OvStorage_Status_PermissionDenied) {
            fprintf(stderr,
                    "write onto an existing directory returned status %d "
                    "instead of PermissionDenied (Win32 publish-refusal "
                    "arm)\n",
                    (int)completion.status);
            goto cleanup;
        }
        {
            completion_prepare(&completion);
            ovstorage_delete_directory(layer,
                                       directory_address,
                                       NULL,
                                       on_status,
                                       &completion);
            completion_wait(&completion);
            if (!completion_succeeded("delete_directory", &completion)) {
                goto cleanup;
            }
        }
    }
#endif

    /* The `prefix` connection config is not implemented by the pure-C
     * backend; ignoring it would silently widen the connection's scope to
     * the whole root, so it must be rejected loudly instead. */
    request = ovstorage_connection_request_create("file");
    root_value = ovstorage_config_value_create_string(root_address);
    if (request == NULL || root_value == NULL) {
        fprintf(stderr, "failed to create the prefixed connection config\n");
        goto cleanup;
    }
    if (!ovstorage_connection_request_add_config(request, "root", root_value)) {
        fprintf(stderr, "failed to add the prefixed connection root\n");
        goto cleanup;
    }
    root_value = ovstorage_config_value_create_string("sub/");
    if (root_value == NULL) {
        fprintf(stderr, "failed to create the prefix config value\n");
        goto cleanup;
    }
    if (!ovstorage_connection_request_add_config(request,
                                                 "prefix",
                                                 root_value)) {
        fprintf(stderr, "failed to add the prefix config\n");
        goto cleanup;
    }
    root_value = NULL;
    completion_prepare(&completion);
    ovstorage_add_connection(layer,
                             "files",
                             &request,
                             NULL,
                             on_connection,
                             &completion);
    /* The layer took the request and reports the rejection through the
     * callback, so the slot is already cleared and the `cleanup` label's
     * unconditional destroy has nothing left to free. */
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_InvalidArgument) {
        fprintf(stderr,
                "add_connection with a `prefix` config returned status %d "
                "instead of InvalidArgument\n",
                (int)completion.status);
        goto cleanup;
    }
    if (strstr(completion.error_message, "prefix") == NULL) {
        fprintf(stderr,
                "the `prefix` rejection did not name the prefix config: %s\n",
                completion.error_message);
        goto cleanup;
    }

    /* Rename: content moves and the source disappears. */
    completion_prepare(&completion);
    ovstorage_rename(layer,
                     object_address,
                     renamed_address,
                     NULL,
                     NULL,
                     on_status,
                     &completion);
    completion_wait(&completion);
    if (!completion_succeeded("rename", &completion)) {
        goto cleanup;
    }
    if (!stat_status_is(layer,
                        &completion,
                        object_address,
                        OvStorage_Status_NotFound,
                        "stat of the rename source")) {
        goto cleanup;
    }
    if (!read_equals(layer,
                     &completion,
                     renamed_address,
                     payload,
                     sizeof(payload) - 1,
                     "read of the rename destination")) {
        goto cleanup;
    }

    /* Whole-object and ranged reads enforce the same etag precondition. */
    {
        OvStorage_ReadOptions options = {0};
        char pinned_etag[256];
        int ranged;

        completion_prepare(&completion);
        ovstorage_stat(layer,
                       renamed_address,
                       &stat_options,
                       NULL,
                       on_info,
                       &completion);
        completion_wait(&completion);
        if (!completion_succeeded("stat for a pinned read", &completion)) {
            goto cleanup;
        }
        if (completion.info == NULL || completion.info->etag == NULL) {
            fprintf(stderr, "stat for a pinned read reported no etag\n");
            goto cleanup;
        }
        /* completion_prepare destroys the stat result; retain its etag. */
        written = snprintf(pinned_etag,
                           sizeof(pinned_etag),
                           "%s",
                           completion.info->etag);
        if (written <= 0 || (size_t)written >= sizeof(pinned_etag)) {
            fprintf(stderr, "pinned read etag is too long\n");
            goto cleanup;
        }

        for (ranged = 0; ranged < 2; ++ranged) {
            options.has_range = ranged != 0;
            options.range_start = 0;
            options.has_range_end = ranged != 0;
            options.range_end_inclusive = sizeof(payload) - 2;
            options.if_match_etag = "stale-etag";
            completion_prepare(&completion);
            ovstorage_read_bytes(layer,
                                 renamed_address,
                                 &options,
                                 NULL,
                                 on_read,
                                 &completion);
            completion_wait(&completion);
            if (completion.status != OvStorage_Status_PreconditionFailed) {
                fprintf(stderr,
                        "read with a stale if_match_etag (ranged=%d) returned "
                        "status %d instead of PreconditionFailed\n",
                        ranged,
                        (int)completion.status);
                goto cleanup;
            }

            options.if_match_etag = pinned_etag;
            completion_prepare(&completion);
            ovstorage_read_bytes(layer,
                                 renamed_address,
                                 &options,
                                 NULL,
                                 on_read,
                                 &completion);
            completion_wait(&completion);
            if (!completion_succeeded("read with a matching if_match_etag",
                                      &completion)) {
                goto cleanup;
            }
            if (completion.bytes.len != sizeof(payload) - 1 ||
                completion.bytes.data == NULL ||
                memcmp(completion.bytes.data, payload, sizeof(payload) - 1) != 0) {
                fprintf(stderr, "read with a matching etag returned unexpected data\n");
                goto cleanup;
            }
        }
    }

    /* Copy: content duplicates and the source remains. */
    completion_prepare(&completion);
    ovstorage_copy(layer,
                   renamed_address,
                   copied_address,
                   NULL,
                   NULL,
                   on_info,
                   &completion);
    completion_wait(&completion);
    if (!completion_succeeded("copy", &completion)) {
        goto cleanup;
    }
    if (!read_equals(layer,
                     &completion,
                     copied_address,
                     payload,
                     sizeof(payload) - 1,
                     "read of the copy destination")) {
        goto cleanup;
    }
    if (!stat_status_is(layer,
                        &completion,
                        renamed_address,
                        OvStorage_Status_Ok,
                        "stat of the copy source")) {
        goto cleanup;
    }

    /* CopyOptions: both preconditions unexercised by every call above,
     * which all pass NULL. A regression that ignores no_overwrite, maps
     * if_match_etag to unconditional overwrite, or mishandles the C
     * marshalling would leave the rest of this suite green. */
    {
        OvStorage_CopyOptions copy_options = {0};
        char copied_etag[256];

        /* no_overwrite onto the existing copy destination must report
         * AlreadyExists, and must not touch the existing content. */
        copy_options.no_overwrite = true;
        completion_prepare(&completion);
        ovstorage_copy(layer,
                       renamed_address,
                       copied_address,
                       &copy_options,
                       NULL,
                       on_info,
                       &completion);
        completion_wait(&completion);
        if (completion.status != OvStorage_Status_AlreadyExists) {
            fprintf(stderr,
                    "no_overwrite copy onto an existing destination "
                    "returned status %d instead of AlreadyExists\n",
                    (int)completion.status);
            goto cleanup;
        }
        copy_options.no_overwrite = false;
        if (!read_equals(layer,
                         &completion,
                         copied_address,
                         payload,
                         sizeof(payload) - 1,
                         "read of the copy destination after a rejected "
                         "no_overwrite copy")) {
            goto cleanup;
        }

        /* Setting both preconditions is rejected before either is
         * evaluated. */
        copy_options.no_overwrite = true;
        copy_options.if_match_etag = "stale-etag";
        completion_prepare(&completion);
        ovstorage_copy(layer,
                       renamed_address,
                       copied_address,
                       &copy_options,
                       NULL,
                       on_info,
                       &completion);
        completion_wait(&completion);
        copy_options.no_overwrite = false;
        if (completion.status != OvStorage_Status_InvalidArgument) {
            fprintf(stderr,
                    "copy with both no_overwrite and if_match_etag "
                    "returned status %d instead of InvalidArgument\n",
                    (int)completion.status);
            goto cleanup;
        }

        /* A stale if_match_etag must report PreconditionFailed and leave
         * the destination untouched. */
        completion_prepare(&completion);
        ovstorage_stat(layer,
                       copied_address,
                       &stat_options,
                       NULL,
                       on_info,
                       &completion);
        completion_wait(&completion);
        if (!completion_succeeded("stat of the copy destination", &completion)) {
            goto cleanup;
        }
        if (completion.info == NULL || completion.info->etag == NULL) {
            fprintf(stderr, "stat of the copy destination reported no etag\n");
            goto cleanup;
        }
        written = snprintf(copied_etag,
                           sizeof(copied_etag),
                           "%s",
                           completion.info->etag);
        if (written <= 0 || (size_t)written >= sizeof(copied_etag)) {
            fprintf(stderr, "copy destination etag is too long\n");
            goto cleanup;
        }

        copy_options.if_match_etag = "stale-etag";
        completion_prepare(&completion);
        ovstorage_copy(layer,
                       renamed_address,
                       copied_address,
                       &copy_options,
                       NULL,
                       on_info,
                       &completion);
        completion_wait(&completion);
        if (completion.status != OvStorage_Status_PreconditionFailed) {
            fprintf(stderr,
                    "copy with a stale if_match_etag returned status %d "
                    "instead of PreconditionFailed\n",
                    (int)completion.status);
            goto cleanup;
        }
        if (!read_equals(layer,
                         &completion,
                         copied_address,
                         payload,
                         sizeof(payload) - 1,
                         "read of the copy destination after a rejected "
                         "if_match_etag copy")) {
            goto cleanup;
        }

        /* The matching etag lets the copy proceed. */
        copy_options.if_match_etag = copied_etag;
        completion_prepare(&completion);
        ovstorage_copy(layer,
                       renamed_address,
                       copied_address,
                       &copy_options,
                       NULL,
                       on_info,
                       &completion);
        completion_wait(&completion);
        if (!completion_succeeded("copy with a matching if_match_etag",
                                  &completion)) {
            goto cleanup;
        }
        if (!read_equals(layer,
                         &completion,
                         copied_address,
                         payload,
                         sizeof(payload) - 1,
                         "read of the copy destination after a matching "
                         "if_match_etag copy")) {
            goto cleanup;
        }

        /* rename shares the same C marshalling (ovc_dispatch_if_dest_from_
         * precondition) as copy above; a spot check that the option
         * actually reaches ovstorage_rename, rather than full precondition
         * coverage again, is what this adds. */
        copy_options.if_match_etag = NULL;
        copy_options.no_overwrite = true;
        completion_prepare(&completion);
        ovstorage_rename(layer,
                         renamed_address,
                         copied_address,
                         &copy_options,
                         NULL,
                         on_status,
                         &completion);
        completion_wait(&completion);
        copy_options.no_overwrite = false;
        if (completion.status != OvStorage_Status_AlreadyExists) {
            fprintf(stderr,
                    "no_overwrite rename onto an existing destination "
                    "returned status %d instead of AlreadyExists\n",
                    (int)completion.status);
            goto cleanup;
        }
        if (!stat_status_is(layer,
                            &completion,
                            renamed_address,
                            OvStorage_Status_Ok,
                            "stat of the rename source after a rejected "
                            "no_overwrite rename")) {
            goto cleanup;
        }
    }

    /* Delete both objects and pin stat-after-delete -> NotFound. */
    completion_prepare(&completion);
    ovstorage_delete(layer, renamed_address, NULL, on_status, &completion);
    completion_wait(&completion);
    if (!completion_succeeded("delete", &completion)) {
        goto cleanup;
    }
    if (!stat_status_is(layer,
                        &completion,
                        renamed_address,
                        OvStorage_Status_NotFound,
                        "stat after delete")) {
        goto cleanup;
    }
    completion_prepare(&completion);
    ovstorage_delete(layer, copied_address, NULL, on_status, &completion);
    completion_wait(&completion);
    if (!completion_succeeded("delete of the copy", &completion)) {
        goto cleanup;
    }
    if (!stat_status_is(layer,
                        &completion,
                        copied_address,
                        OvStorage_Status_NotFound,
                        "stat after deleting the copy")) {
        goto cleanup;
    }

    exit_code = EXIT_SUCCESS;

cleanup:
    ovstorage_layer_handle_destroy(layer);
    free(capped_payload);
    ovstorage_stack_config_destroy(config);
    ovstorage_connection_request_destroy(request);
    ovstorage_config_value_destroy(root_value);
    ovstorage_registry_destroy(registry);
    ovstorage_error_clear(&error);
    if (completion_initialized) {
        completion_destroy(&completion);
    }
    if (stream_initialized) {
        stream_completion_destroy(&stream);
    }
    if (paths_initialized && unlink(native_object) != 0 && errno != ENOENT) {
        fprintf(stderr, "unlink failed: %s\n", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    if (paths_initialized && unlink(native_renamed) != 0 && errno != ENOENT) {
        fprintf(stderr, "unlink failed: %s\n", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    if (paths_initialized && unlink(native_copied) != 0 && errno != ENOENT) {
        fprintf(stderr, "unlink failed: %s\n", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    if (paths_initialized && unlink(native_capped) != 0 && errno != ENOENT) {
        fprintf(stderr, "unlink of the capped object failed: %s\n", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    if (directory != NULL && rmdir(directory) != 0) {
        fprintf(stderr, "rmdir failed: %s\n", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    return exit_code;
}

/* One ovstorage_read_into into a fresh buffer of `dst_len` bytes plus a
 * guard byte. Ok must deliver exactly `expected` and leave the rest of the
 * buffer and the guard untouched; any other status must deliver no byte
 * count and no Info. */
static int read_into_case(OvStorage_LayerHandle *layer,
                          Completion *completion,
                          const char *label,
                          const char *address,
                          const OvStorage_ReadOptions *options,
                          size_t dst_len,
                          OvStorage_Status expected_status,
                          const uint8_t *expected,
                          size_t expected_len)
{
    uint8_t *dst;
    size_t index;
    int ok = 1;

    dst = (uint8_t *)malloc(dst_len + 1);
    if (dst == NULL) {
        fprintf(stderr, "%s: could not allocate the destination\n", label);
        return 0;
    }
    memset(dst, 0xA5, dst_len + 1);
    completion_prepare(completion);
    ovstorage_read_into(layer, address, options, NULL, dst, dst_len,
                        on_read_into, completion);
    completion_wait(completion);
    if (completion->status != expected_status) {
        fprintf(stderr, "%s: status %d, expected %d%s%s\n", label,
                (int)completion->status, (int)expected_status,
                completion->error_message[0] == '\0' ? "" : ": ",
                completion->error_message);
        ok = 0;
    } else if (expected_status == OvStorage_Status_Ok) {
        if (completion->had_error || completion->info == NULL ||
            completion->bytes_written != expected_len ||
            (expected_len != 0 && memcmp(dst, expected, expected_len) != 0)) {
            fprintf(stderr, "%s: wrote %zu bytes, expected %zu, or the "
                    "bytes or Info differ\n", label,
                    completion->bytes_written, expected_len);
            ok = 0;
        }
        for (index = expected_len; ok && index < dst_len; ++index) {
            if (dst[index] != 0xA5) {
                fprintf(stderr, "%s: wrote past the payload\n", label);
                ok = 0;
            }
        }
    } else if (!completion->had_error || completion->info != NULL ||
               completion->bytes_written != 0) {
        fprintf(stderr, "%s: a failure carried output\n", label);
        ok = 0;
    }
    if (ok && dst[dst_len] != 0xA5) {
        fprintf(stderr, "%s: wrote past dst_len\n", label);
        ok = 0;
    }
    if (ok && expected_status == OvStorage_Status_ReadCapExceeded &&
        ovstorage_status_is_retryable(completion->status)) {
        fprintf(stderr, "%s: ReadCapExceeded must not be retryable\n", label);
        ok = 0;
    }
    free(dst);
    return ok;
}

static int write_object(OvStorage_LayerHandle *layer,
                        Completion *completion,
                        const char *address,
                        const uint8_t *data,
                        size_t len)
{
    OvStorage_WriteOptions write_options = {0};

    completion_prepare(completion);
    ovstorage_write(layer, address, data, len, &write_options, NULL, on_info,
                    completion);
    completion_wait(completion);
    return completion_succeeded("write for read_into", completion);
}

/* ovstorage_read_into against a config-built file Stack: whole reads (a
 * local delegate read straight into the buffer), ranged reads (plugin
 * Bytes copied once), short reads, the cap from dst_len and max_bytes,
 * if_match_etag, an empty object, and argument errors. */
int ovstorage_c_source_read_into_c(void)
{
    static const uint8_t payload[] = "ovstorage read_into cc-test payload";
    const size_t payload_len = sizeof(payload) - 1;
    const size_t large_len = 3 * 64 * 1024 + 17;
    char directory_storage[OVC_TEMP_DIR_PATH_MAX];
    char encoded_directory[3 * (OVC_TEMP_DIR_PATH_MAX + 2) + 8];
    char root_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char object_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char empty_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char large_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char native_object[OVC_TEMP_DIR_PATH_MAX + 64];
    char native_empty[OVC_TEMP_DIR_PATH_MAX + 64];
    char native_large[OVC_TEMP_DIR_PATH_MAX + 64];
    char config_toml[3 * OVC_TEMP_DIR_PATH_MAX + 512];
    char etag[512];
    OvStorage_Registry *registry = NULL;
    OvStorage_StackConfig *config = NULL;
    OvStorage_LayerHandle *layer = NULL;
    OvStorage_Error error = {0};
    OvStorage_StackBuildOptions build_options = {0};
    OvStorage_StatOptions stat_options = {0};
    OvStorage_ReadOptions options = {0};
    Completion completion;
    uint8_t *large = NULL;
    uint8_t one = 0;
    char *directory = NULL;
    int completion_initialized = 0;
    int paths_initialized = 0;
    int exit_code = EXIT_FAILURE;
    int written;
    size_t index;

    if (ovc_temp_dir_create("ovstorage-c-source-cc-test-read-into",
                            directory_storage,
                            sizeof(directory_storage)) != 0) {
        fprintf(stderr, "creating a temporary directory failed: %s\n",
                strerror(errno));
        goto cleanup;
    }
    directory = directory_storage;
    if (test_file_url_path(directory, encoded_directory,
                           sizeof(encoded_directory)) != 0) {
        fprintf(stderr, "temporary URL directory is too long\n");
        goto cleanup;
    }
    written = snprintf(root_address, sizeof(root_address), "file://%s/",
                       encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(root_address)) {
        goto cleanup;
    }
    written = snprintf(object_address, sizeof(object_address),
                       "file://%s/into.bin", encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(object_address)) {
        goto cleanup;
    }
    written = snprintf(empty_address, sizeof(empty_address),
                       "file://%s/into-empty.bin", encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(empty_address)) {
        goto cleanup;
    }
    written = snprintf(large_address, sizeof(large_address),
                       "file://%s/into-large.bin", encoded_directory);
    if (written < 0 || (size_t)written >= sizeof(large_address)) {
        goto cleanup;
    }
    written = snprintf(native_object, sizeof(native_object), "%s/into.bin",
                       directory);
    if (written < 0 || (size_t)written >= sizeof(native_object)) {
        goto cleanup;
    }
    written = snprintf(native_empty, sizeof(native_empty),
                       "%s/into-empty.bin", directory);
    if (written < 0 || (size_t)written >= sizeof(native_empty)) {
        goto cleanup;
    }
    written = snprintf(native_large, sizeof(native_large),
                       "%s/into-large.bin", directory);
    if (written < 0 || (size_t)written >= sizeof(native_large)) {
        goto cleanup;
    }
    paths_initialized = 1;
    if (!completion_init(&completion)) {
        goto cleanup;
    }
    completion_initialized = 1;

    written = snprintf(config_toml, sizeof(config_toml),
                       "[ovstorage]\n"
                       "root = \"files\"\n"
                       "[ovstorage.layers.files]\n"
                       "kind = \"file\"\n"
                       "[[ovstorage.connections]]\n"
                       "target = \"files\"\n"
                       "backend_kind = \"file\"\n"
                       "config = { root = \"%s\" }\n",
                       root_address);
    if (written < 0 || (size_t)written >= sizeof(config_toml)) {
        goto cleanup;
    }
    registry = ovstorage_registry_create();
    if (registry == NULL ||
        !status_succeeded("StackConfig::from_toml_str",
                          ovstorage_stack_config_from_toml_str(
                              config_toml, &config, &error),
                          &error) ||
        !status_succeeded("stack_build_from_config",
                          ovstorage_stack_build_from_config(
                              config, registry, &build_options, &layer,
                              &error),
                          &error) ||
        layer == NULL) {
        goto cleanup;
    }

    large = (uint8_t *)malloc(large_len);
    if (large == NULL) {
        goto cleanup;
    }
    for (index = 0; index < large_len; ++index) {
        large[index] = (uint8_t)(index * 7u + index / 251u);
    }
    if (!write_object(layer, &completion, object_address, payload,
                      payload_len) ||
        !write_object(layer, &completion, empty_address, NULL, 0) ||
        !write_object(layer, &completion, large_address, large, large_len)) {
        goto cleanup;
    }

    /* Whole objects. */
    if (!read_into_case(layer, &completion, "whole read_into", object_address,
                        &options, payload_len, OvStorage_Status_Ok, payload,
                        payload_len) ||
        !read_into_case(layer, &completion, "whole read_into, NULL options",
                        object_address, NULL, payload_len + 10,
                        OvStorage_Status_Ok, payload, payload_len) ||
        !read_into_case(layer, &completion, "whole read_into one byte short",
                        object_address, &options, payload_len - 1,
                        OvStorage_Status_ReadCapExceeded, NULL, 0) ||
        !read_into_case(layer, &completion, "large read_into", large_address,
                        &options, large_len, OvStorage_Status_Ok, large,
                        large_len) ||
        !read_into_case(layer, &completion, "large read_into one byte short",
                        large_address, &options, large_len - 1,
                        OvStorage_Status_ReadCapExceeded, NULL, 0) ||
        !read_into_case(layer, &completion, "empty read_into", empty_address,
                        &options, 4, OvStorage_Status_Ok, NULL, 0)) {
        goto cleanup;
    }
    completion_prepare(&completion);
    ovstorage_read_into(layer, empty_address, &options, NULL, NULL, 0,
                        on_read_into, &completion);
    completion_wait(&completion);
    if (!completion_succeeded("empty read_into with no buffer", &completion) ||
        completion.bytes_written != 0) {
        goto cleanup;
    }

    /* max_bytes below dst_len is the cap. */
    options.has_max_bytes = true;
    options.max_bytes = payload_len - 1;
    if (!read_into_case(layer, &completion, "read_into over max_bytes",
                        object_address, &options, payload_len + 10,
                        OvStorage_Status_ReadCapExceeded, NULL, 0)) {
        goto cleanup;
    }
    options.max_bytes = payload_len;
    if (!read_into_case(layer, &completion, "read_into at max_bytes",
                        object_address, &options, payload_len + 10,
                        OvStorage_Status_Ok, payload, payload_len)) {
        goto cleanup;
    }
    options.has_max_bytes = false;

    /* Ranges: exact, short past the end, open-ended, and over the cap. */
    options.has_range = true;
    options.range_start = 3;
    options.has_range_end = true;
    options.range_end_inclusive = 9;
    if (!read_into_case(layer, &completion, "ranged read_into",
                        object_address, &options, 7, OvStorage_Status_Ok,
                        payload + 3, 7) ||
        !read_into_case(layer, &completion, "ranged read_into over dst_len",
                        object_address, &options, 6,
                        OvStorage_Status_ReadCapExceeded, NULL, 0)) {
        goto cleanup;
    }
    options.range_start = payload_len - 2;
    options.range_end_inclusive = payload_len + 50;
    if (!read_into_case(layer, &completion, "ranged read_into past the end",
                        object_address, &options, 16, OvStorage_Status_Ok,
                        payload + payload_len - 2, 2)) {
        goto cleanup;
    }
    options.has_range_end = false;
    options.range_start = 64 * 1024 - 5;
    if (!read_into_case(layer, &completion, "open-ended ranged read_into",
                        large_address, &options, large_len,
                        OvStorage_Status_Ok, large + 64 * 1024 - 5,
                        large_len - (64 * 1024 - 5))) {
        goto cleanup;
    }
    memset(&options, 0, sizeof(options));

    /* if_match_etag. */
    completion_prepare(&completion);
    ovstorage_stat(layer, object_address, &stat_options, NULL, on_info,
                   &completion);
    completion_wait(&completion);
    if (!completion_succeeded("stat for read_into", &completion) ||
        completion.info == NULL || completion.info->etag == NULL) {
        goto cleanup;
    }
    written = snprintf(etag, sizeof(etag), "%s", completion.info->etag);
    if (written <= 0 || (size_t)written >= sizeof(etag)) {
        goto cleanup;
    }
    options.if_match_etag = etag;
    if (!read_into_case(layer, &completion, "read_into, matching etag",
                        object_address, &options, payload_len,
                        OvStorage_Status_Ok, payload, payload_len)) {
        goto cleanup;
    }
    options.if_match_etag = "stale-etag";
    if (!read_into_case(layer, &completion, "read_into, stale etag",
                        object_address, &options, payload_len,
                        OvStorage_Status_PreconditionFailed, NULL, 0)) {
        goto cleanup;
    }
    options.has_range = true;
    options.range_start = 1;
    if (!read_into_case(layer, &completion, "ranged read_into, stale etag",
                        object_address, &options, payload_len,
                        OvStorage_Status_PreconditionFailed, NULL, 0)) {
        goto cleanup;
    }
    memset(&options, 0, sizeof(options));

    /* Argument errors. */
    if (!read_into_case(layer, &completion, "read_into of a directory",
                        root_address, &options, 4,
                        OvStorage_Status_InvalidArgument, NULL, 0)) {
        goto cleanup;
    }
    completion_prepare(&completion);
    ovstorage_read_into(layer, object_address, &options, NULL, NULL, 1,
                        on_read_into, &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_InvalidArgument) {
        fprintf(stderr, "read_into with a NULL buffer returned status %d\n",
                (int)completion.status);
        goto cleanup;
    }
    completion_prepare(&completion);
    ovstorage_read_into(NULL, object_address, &options, NULL, &one, 1,
                        on_read_into, &completion);
    completion_wait(&completion);
    if (completion.status != OvStorage_Status_InvalidArgument) {
        fprintf(stderr, "read_into with a NULL handle returned status %d\n",
                (int)completion.status);
        goto cleanup;
    }

    exit_code = EXIT_SUCCESS;

cleanup:
    ovstorage_layer_handle_destroy(layer);
    free(large);
    ovstorage_stack_config_destroy(config);
    ovstorage_registry_destroy(registry);
    ovstorage_error_clear(&error);
    if (completion_initialized) {
        completion_destroy(&completion);
    }
    if (paths_initialized) {
        const char *paths[3];

        paths[0] = native_object;
        paths[1] = native_empty;
        paths[2] = native_large;
        for (index = 0; index < 3; ++index) {
            if (unlink(paths[index]) != 0 && errno != ENOENT) {
                fprintf(stderr, "unlink failed: %s\n", strerror(errno));
                exit_code = EXIT_FAILURE;
            }
        }
    }
    if (directory != NULL && rmdir(directory) != 0) {
        fprintf(stderr, "rmdir failed: %s\n", strerror(errno));
        exit_code = EXIT_FAILURE;
    }
    return exit_code;
}

#if !defined(_WIN32)
typedef struct UnreadableLinkList {
    Completion completion;
    const char *root_url;
    unsigned seen[4];
} UnreadableLinkList;

static void on_unreadable_link_list(const OvStorage_Info *entry,
                                    const OvStorage_Error *error, bool done,
                                    void *context)
{
    UnreadableLinkList *list = context;
    /* The shared file fixture also creates a/ and b/ under the root. */
    const char *const names[] = {"a/", "b/", "plain", "locked/"};
    size_t i;

    if (!done && entry != NULL && entry->address != NULL) {
        for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            char url[WATCH_URL_SIZE];
            join_path(url, sizeof(url), list->root_url, names[i]);
            if (strcmp(entry->address, url) == 0) {
                ++list->seen[i];
                break;
            }
        }
    }
    on_list_entry(entry, error, done, &list->completion);
}

typedef struct UnreadableLinkWatch {
    WatchResult result;
    char link_url[WATCH_URL_SIZE];
    unsigned link_events;
} UnreadableLinkWatch;

static void on_unreadable_link_watch(const OvStorage_BackendChangeEvent *event,
                                     const OvStorage_Error *error, bool done,
                                     void *context)
{
    UnreadableLinkWatch *watch = context;
    if (event != NULL && event->kind == OvStorage_BackendChangeEventKind_Object &&
        event->address != NULL && strcmp(event->address, watch->link_url) == 0) {
        ++watch->link_events;
    }
    watch_callback(event, error, done, &watch->result);
}

int ovstorage_c_source_posix_list_survives_unreadable_link_target(void)
{
    FileFixture fixture;
    UnreadableLinkList list = {0};
    UnreadableLinkWatch watch = {0};
    OvStorage_ListOptions list_options = {0};
    OvStorage_WatchDirectoryOptions watch_options = {0};
    char plain[WATCH_PATH_SIZE], locked[WATCH_PATH_SIZE], target[WATCH_PATH_SIZE];
    char link[WATCH_PATH_SIZE], link2[WATCH_PATH_SIZE], after[WATCH_PATH_SIZE];
    char after_url[WATCH_URL_SIZE];
    struct stat info;
    size_t i;
    int ok;

    if (geteuid() == 0) {
        fprintf(stderr, "skipping unreadable link target contract: root bypasses mode bits\n");
        return 0;
    }

    fixture_init(&fixture, false);
    join_path(plain, sizeof(plain), fixture.directory, "plain");
    join_path(locked, sizeof(locked), fixture.directory, "locked");
    join_path(target, sizeof(target), locked, "target");
    join_path(link, sizeof(link), fixture.directory, "link");
    join_path(link2, sizeof(link2), fixture.directory, "link2");
    /* Object events arrive in address order; the sentinel follows link2. */
    join_path(after, sizeof(after), fixture.directory, "sentinel");
    write_file(plain);
    make_directory(locked);
    write_file(target);
    assert(symlink("locked/target", link) == 0);
    assert(chmod(locked, 0) == 0);
    assert(stat(link, &info) == -1 && errno == EACCES);

    list.root_url = fixture.root_url;
    assert(completion_init(&list.completion));
    ovstorage_list(fixture.handle, fixture.root_url, &list_options, NULL,
                   on_unreadable_link_list, &list);
    completion_wait(&list.completion);
    ok = completion_succeeded("list with unreadable link", &list.completion);
    for (i = 0; i < sizeof(list.seen) / sizeof(list.seen[0]); ++i) {
        ok = ok && list.seen[i] == 1;
    }
    ok = ok && list.completion.listed == 4;
    completion_destroy(&list.completion);

    make_url(watch.link_url, sizeof(watch.link_url), link2);
    make_url(after_url, sizeof(after_url), after);
    result_init(&watch.result);
    watch.result.needle = after_url;
    watch_options.poll_interval_ms = 100;
    ovstorage_watch_directory(fixture.handle, fixture.root_url, &watch_options,
                              watch.result.cancel, on_unreadable_link_watch, &watch);
    wait_count_timeout(&watch.result, &watch.result.opened, 1, 5000);
    assert(symlink("locked/target", link2) == 0);
    write_file(after);
    wait_count_timeout(&watch.result, &watch.result.needle_created, 1, 5000);
    assert(ovc_mutex_lock(&watch.result.mutex) == 0);
    ok = ok && watch.result.terminals == 0;
    assert(ovc_mutex_unlock(&watch.result.mutex) == 0);
    stop_watch(&watch.result);
    ok = ok && watch.link_events == 0;
    result_clear(&watch.result);

    assert(chmod(locked, 0700) == 0);
    assert(unlink(link) == 0);
    assert(unlink(link2) == 0);
    assert(unlink(after) == 0);
    assert(unlink(target) == 0);
    assert(unlink(plain) == 0);
    assert(rmdir(locked) == 0);
    fixture_clear(&fixture);
    return ok ? 0 : 1;
}
#endif

#if defined(_WIN32)
/* Hold contracts for the file backend's Win32 primitives.
 *
 * Two kinds of holder, as win32_file_primitives.h describes. One that shares
 * delete (FILE_SHARE_DELETE, which is how a scanner holds a file) no longer
 * blocks anything: deletes and renames use POSIX semantics, so the name is
 * removed or replaced at once while the holder still has the file open. One
 * that does not share delete refuses every open for DELETE access while it
 * holds; a delete or rename then waits it out: the file backend until the
 * connection's held_name_wait_ms (30 s by default) or its caller's cancel,
 * the cleanup helpers until their OVC_TEST_HELD_NAME_WAIT_NS, a primitive
 * called directly until the deadline a test passes. */

/* How long a transient hold lasts: well inside every deadline above, and
 * long enough that the backend's worker reaches the held primitive first. */
#define HOLD_TRANSIENT_NS UINT64_C(300000000)

/* The deadline these contracts pass to a primitive they call directly to
 * show that a hold outlasting it is reported once it passes. */
#define HOLD_DIRECT_DEADLINE_NS UINT64_C(500000000)

/* Whether a hold shares delete. */
#define HOLD_DENIES_DELETE 0
#define HOLD_SHARES_DELETE 1

typedef struct HoldFixture {
    char directory[OVC_TEMP_DIR_PATH_MAX];
    char encoded[3 * (OVC_TEMP_DIR_PATH_MAX + 2) + 8];
    OvStorage_Registry *registry;
    OvStorage_StackConfig *config;
    OvStorage_LayerHandle *layer;
    Completion completion;
    int directory_created;
    int completion_initialized;
} HoldFixture;

typedef struct HoldRelease {
    HANDLE handle;
    uint64_t hold_ns;
    ovc_thread thread;
    int started;
} HoldRelease;

static int hold_fixture_build_stack(HoldFixture *fixture,
                                    const char *root_address,
                                    const char *connection_config)
{
    char config_toml[3 * OVC_TEMP_DIR_PATH_MAX + 512];
    OvStorage_Error error = {0};
    OvStorage_StackBuildOptions build_options = {0};
    int written;
    int ok;

    written = snprintf(config_toml, sizeof(config_toml),
                       "[ovstorage]\n"
                       "root = \"files\"\n"
                       "[ovstorage.layers.files]\n"
                       "kind = \"file\"\n"
                       "[[ovstorage.connections]]\n"
                       "target = \"files\"\n"
                       "backend_kind = \"file\"\n"
                       "config = { root = \"%s\"%s }\n",
                       root_address,
                       connection_config);
    if (written < 0 || (size_t)written >= sizeof(config_toml)) {
        return 0;
    }
    if (!completion_init(&fixture->completion)) {
        return 0;
    }
    fixture->completion_initialized = 1;
    fixture->registry = ovstorage_registry_create();
    ok = fixture->registry != NULL &&
         status_succeeded("StackConfig::from_toml_str",
                          ovstorage_stack_config_from_toml_str(
                              config_toml, &fixture->config, &error),
                          &error) &&
         status_succeeded("stack_build_from_config",
                          ovstorage_stack_build_from_config(
                              fixture->config,
                              fixture->registry,
                              &build_options,
                              &fixture->layer,
                              &error),
                          &error) &&
         fixture->layer != NULL;
    ovstorage_error_clear(&error);
    return ok;
}

/* Open the fixture with `connection_config` (more `key = value` pairs, or
 * "") added to the connection's config. */
static int hold_fixture_open_with(HoldFixture *fixture,
                                  const char *prefix,
                                  const char *connection_config)
{
    char root_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    int written;

    memset(fixture, 0, sizeof(*fixture));
    if (ovc_temp_dir_create(prefix,
                            fixture->directory,
                            sizeof(fixture->directory)) != 0) {
        fprintf(stderr, "creating a temporary directory failed: %s\n",
                strerror(errno));
        return 0;
    }
    fixture->directory_created = 1;
    if (test_file_url_path(fixture->directory,
                           fixture->encoded,
                           sizeof(fixture->encoded)) != 0) {
        fprintf(stderr, "temporary URL directory is too long\n");
        return 0;
    }
    written = snprintf(root_address, sizeof(root_address), "file://%s/",
                       fixture->encoded);
    if (written < 0 || (size_t)written >= sizeof(root_address)) {
        return 0;
    }
    return hold_fixture_build_stack(fixture, root_address, connection_config);
}

static int hold_fixture_open(HoldFixture *fixture, const char *prefix)
{
    return hold_fixture_open_with(fixture, prefix, "");
}

/* Tear the fixture down; the directory must be empty by then. */
static int hold_fixture_close(HoldFixture *fixture)
{
    int ok;

    ok = 1;
    ovstorage_layer_handle_destroy(fixture->layer);
    ovstorage_stack_config_destroy(fixture->config);
    ovstorage_registry_destroy(fixture->registry);
    if (fixture->completion_initialized) {
        completion_destroy(&fixture->completion);
    }
    if (fixture->directory_created && rmdir(fixture->directory) != 0) {
        fprintf(stderr, "rmdir failed: %s\n", strerror(errno));
        ok = 0;
    }
    return ok;
}

/* The `file://` address and the native path of `name` under the fixture; a
 * directory's `name` ends in '/', which the native path drops. */
static int hold_paths(const HoldFixture *fixture,
                      const char *name,
                      char *address,
                      size_t address_size,
                      char *native,
                      size_t native_size)
{
    size_t name_length;
    int written;

    written = snprintf(address, address_size, "file://%s/%s",
                       fixture->encoded, name);
    if (written < 0 || (size_t)written >= address_size) {
        return 0;
    }
    name_length = strlen(name);
    if (name_length > 0 && name[name_length - 1] == '/') {
        --name_length;
    }
    written = snprintf(native, native_size, "%s\\%.*s", fixture->directory,
                       (int)name_length, name);
    return written >= 0 && (size_t)written < native_size;
}

static int hold_write_with(HoldFixture *fixture,
                           Completion *completion,
                           const char *address,
                           const uint8_t *data,
                           size_t len,
                           const char *label)
{
    OvStorage_WriteOptions options = {0};

    completion_prepare(completion);
    ovstorage_write(fixture->layer, address, data, len, &options, NULL,
                    on_info, completion);
    completion_wait(completion);
    return completion_succeeded(label, completion);
}

static int hold_write(HoldFixture *fixture,
                      const char *address,
                      const uint8_t *data,
                      size_t len,
                      const char *label)
{
    return hold_write_with(fixture, &fixture->completion, address, data, len,
                           label);
}

/* Open `native` the way another process holds it: readable, sharing reads
 * and writes, and sharing delete only when `shares_delete` (a scanner does;
 * a holder that must keep the name does not). */
static HANDLE hold_open(const char *native, int directory, int shares_delete)
{
    wchar_t *wide;
    HANDLE handle;

    wide = ovc_test_wide_path(native);
    if (wide == NULL) {
        return INVALID_HANDLE_VALUE;
    }
    handle = CreateFileW(wide,
                         GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE |
                             (shares_delete ? FILE_SHARE_DELETE : 0),
                         NULL,
                         OPEN_EXISTING,
                         directory ? FILE_FLAG_BACKUP_SEMANTICS
                                   : FILE_ATTRIBUTE_NORMAL,
                         NULL);
    free(wide);
    if (handle == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "opening the hold on %s failed: Win32 error %lu\n",
                native, (unsigned long)GetLastError());
    }
    return handle;
}

/* Whether a name is in its directory at all: a delete-pending name still is,
 * and answers ERROR_ACCESS_DENIED rather than ERROR_FILE_NOT_FOUND. */
static int hold_name_present(const char *native)
{
    wchar_t *wide;
    DWORD attributes;
    DWORD error;

    wide = ovc_test_wide_path(native);
    if (wide == NULL) {
        return 1;
    }
    attributes = GetFileAttributesW(wide);
    error = GetLastError();
    free(wide);
    return attributes != INVALID_FILE_ATTRIBUTES ||
           (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND);
}

void ovc_file_test_win32_refuse_attributes(const char *name, unsigned long error);

typedef struct Win32ListedFile {
    char address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    uint64_t size;
    bool has_size;
} Win32ListedFile;

typedef struct Win32FileListing {
    Completion *completion;
    const char *paging_name;
    Win32ListedFile files[3];
    size_t count;
    int invalid;
} Win32FileListing;

static void on_win32_listed_file(const OvStorage_Info *entry,
                                 const OvStorage_Error *error, bool done,
                                 void *context)
{
    Win32FileListing *list = context;
    Win32ListedFile *file;
    size_t length;

    if (done) {
        on_list_entry(entry, error, done, list->completion);
        return;
    }
    if (entry == NULL || entry->address == NULL) {
        list->invalid = 1;
        return;
    }
    /* Retain every fixture entry. On the live drive only the paging
     * file's listed address is needed for the subsequent stat. */
    if (list->paging_name != NULL) {
        const char *slash = strrchr(entry->address, '/');
        if (slash == NULL || _stricmp(slash + 1, list->paging_name) != 0) {
            return;
        }
    }
    length = strlen(entry->address);
    if (list->count == sizeof(list->files) / sizeof(list->files[0]) ||
        length >= sizeof(list->files[0].address)) {
        list->invalid = 1;
        return;
    }
    file = &list->files[list->count++];
    memcpy(file->address, entry->address, length + 1);
    file->has_size = entry->has_size;
    file->size = entry->size;
}

static int win32_list_files(HoldFixture *fixture, const char *root,
                            const char *paging_name, Win32FileListing *list)
{
    OvStorage_ListOptions options = {0};

    memset(list, 0, sizeof(*list));
    list->completion = &fixture->completion;
    list->paging_name = paging_name;
    completion_prepare(list->completion);
    ovstorage_list(fixture->layer, root, &options, NULL, on_win32_listed_file, list);
    completion_wait(list->completion);
    if (list->invalid) {
        fprintf(stderr, "unexpected entry while listing %s\n", root);
        return 0;
    }
    return completion_succeeded(root, list->completion);
}

static int win32_check_fixture_listing(HoldFixture *fixture, const char *root,
                                       const Win32ListedFile *expected, size_t count)
{
    Win32FileListing list;
    size_t i, j;

    if (!win32_list_files(fixture, root, NULL, &list)) {
        return 0;
    }
    if (list.count != count) {
        fprintf(stderr, "list of %s returned %zu entries, expected %zu\n",
                root, list.count, count);
        return 0;
    }
    for (i = 0; i < count; ++i) {
        for (j = 0; j < count; ++j) {
            if (strcmp(list.files[j].address, expected[i].address) == 0 &&
                list.files[j].has_size && list.files[j].size == expected[i].size) {
                break;
            }
        }
        if (j == count) {
            fprintf(stderr, "list missing %s with size %llu\n", expected[i].address,
                    (unsigned long long)expected[i].size);
            return 0;
        }
    }
    return 1;
}

static int win32_check_paging_file(const char *root, const char *name)
{
    HoldFixture drive = {0};
    Win32FileListing list;
    int ok = 0;

    if (!hold_fixture_build_stack(&drive, root, "")) {
        fprintf(stderr, "building the file stack for %s failed\n", root);
        goto cleanup;
    }
    if (!win32_list_files(&drive, root, name, &list)) {
        goto cleanup;
    }
    if (list.count != 1) {
        fprintf(stderr, "list of %s returned %zu entries named %s\n", root, list.count, name);
        goto cleanup;
    }
    if (!stat_status_is(drive.layer, &drive.completion, list.files[0].address,
                        OvStorage_Status_Ok, list.files[0].address)) {
        goto cleanup;
    }
    if (drive.completion.info == NULL || !drive.completion.info->has_size ||
        drive.completion.info->size == 0) {
        fprintf(stderr, "stat of %s did not return a positive size\n", list.files[0].address);
        goto cleanup;
    }
    ok = 1;
cleanup:
    return hold_fixture_close(&drive) && ok;
}

static int win32_check_live_paging_file(void)
{
    wchar_t paths[][sizeof("A:\\pagefile.sys")] = {L"A:\\pagefile.sys", L"A:\\swapfile.sys"};
    DWORD drives = GetLogicalDrives();
    int letter;
    size_t i;

    if (drives == 0) {
        fprintf(stderr, "GetLogicalDrives failed: %lu\n", GetLastError());
        return 0;
    }
    for (letter = 0; letter < 26; ++letter) {
        wchar_t drive[] = L"A:\\";
        drive[0] = (wchar_t)(L'A' + letter);
        if ((drives & (1UL << letter)) == 0 || GetDriveTypeW(drive) != DRIVE_FIXED) {
            continue;
        }
        for (i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
            WIN32_FILE_ATTRIBUTE_DATA data;

            paths[i][0] = drive[0];
            if (!GetFileAttributesExW(paths[i], GetFileExInfoStandard, &data) &&
                GetLastError() == ERROR_SHARING_VIOLATION) {
                char root[sizeof("file:///A:/")];
                char name[sizeof("pagefile.sys")];
                (void)snprintf(root, sizeof(root), "file:///%c:/", 'A' + letter);
                (void)snprintf(name, sizeof(name), "%ls", paths[i] + 3);
                return win32_check_paging_file(root, name);
            }
        }
    }
    fprintf(stderr, "skipping live paging-file check: no fixed drive has a paging file "
                    "that refuses attributes with ERROR_SHARING_VIOLATION\n");
    return 1;
}

/* Both layers inspect the same temp directory. On the contained connection,
 * list's per-child resolve and stat's resolve exercise the walk up from the
 * seam-refused realpath. A no-sharing hold still permits
 * GetFileAttributesExW because share checks apply only to data and delete
 * access. The seam supplies the paging file's refusal on an ordinary file. */
int ovstorage_c_source_win32_unstatable_entries_list_contract(void)
{
    static const char *const names[] = {"plain", "ovstorage-cc-refused-attributes.bin", "pending"};
    HoldFixture fixture;
    HoldFixture unscoped = {0};
    HoldFixture *const stacks[] = {&fixture, &unscoped};
    Win32ListedFile files[3] = {0};
    char missing_child[sizeof(files[2].address) + sizeof("/child")];
    char native[3][OVC_TEMP_DIR_PATH_MAX + 128] = {0};
    char root[sizeof(fixture.encoded) + sizeof("file:///")];
    HANDLE pending = INVALID_HANDLE_VALUE;
    FILE_DISPOSITION_INFO disposition = {TRUE};
    WIN32_FILE_ATTRIBUTE_DATA data;
    wchar_t *wide = NULL;
    size_t i;
    int ok = 0;

    if (!hold_fixture_open(&fixture, "ovstorage-c-source-cc-test-list")) {
        fprintf(stderr, "opening the list fixture failed\n");
        goto cleanup;
    }
    if (!hold_fixture_build_stack(&unscoped, "file:///", "")) {
        fprintf(stderr, "building the unscoped file stack failed\n");
        goto cleanup;
    }
    (void)snprintf(root, sizeof(root), "file://%s/", fixture.encoded);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        size_t len = strlen(names[i]);
        if (!hold_paths(&fixture, names[i], files[i].address, sizeof(files[i].address),
                        native[i], sizeof(native[i]))) {
            fprintf(stderr, "constructing the paths for %s failed\n", names[i]);
            goto cleanup;
        }
        files[i].size = len;
        if (!hold_write(&fixture, files[i].address, (const uint8_t *)names[i], len, names[i])) {
            goto cleanup;
        }
    }
    /* Arm after the writes: a refused name without a record keeps its refusal. */
    ovc_file_test_win32_refuse_attributes(names[1], ERROR_SHARING_VIOLATION);
    for (i = 0; i < sizeof(stacks) / sizeof(stacks[0]); ++i) {
        HoldFixture *stack = stacks[i];
        if (!win32_check_fixture_listing(stack, root, files, 3) ||
            !stat_status_is(stack->layer, &stack->completion, files[1].address,
                            OvStorage_Status_Ok, names[1])) {
            goto cleanup;
        }
        if (stack->completion.info == NULL || !stack->completion.info->has_size ||
            stack->completion.info->size != files[1].size) {
            fprintf(stderr, "stat of %s returned the wrong size\n", names[1]);
            goto cleanup;
        }
    }
    wide = ovc_test_wide_path(native[2]);
    if (wide == NULL) {
        fprintf(stderr, "converting the pending path failed\n");
        goto cleanup;
    }
    pending = ovc_win32_open_for_delete(wide, 0, 0);
    if (pending == INVALID_HANDLE_VALUE ||
        !ovc_win32_set_information(pending, FileDispositionInfo,
                                   &disposition, (DWORD)sizeof(disposition))) {
        fprintf(stderr, "marking %s delete-pending failed: %lu\n", native[2], GetLastError());
        goto cleanup;
    }
    if (GetFileAttributesExW(wide, GetFileExInfoStandard, &data) ||
        GetLastError() != ERROR_ACCESS_DENIED) {
        fprintf(stderr, "delete-pending attribute probe did not report ERROR_ACCESS_DENIED\n");
        goto cleanup;
    }
    for (i = 0; i < sizeof(stacks) / sizeof(stacks[0]); ++i) {
        HoldFixture *stack = stacks[i];
        if (!win32_check_fixture_listing(stack, root, files, 2) ||
            !stat_status_is(stack->layer, &stack->completion, files[2].address,
                            OvStorage_Status_NotFound, names[2])) {
            goto cleanup;
        }
    }
    if (!CloseHandle(pending)) {
        fprintf(stderr, "closing the delete-pending handle failed: %lu\n", GetLastError());
        goto cleanup;
    }
    pending = INVALID_HANDLE_VALUE;
    if (hold_name_present(native[2])) {
        fprintf(stderr, "delete-pending name survived its last close\n");
        goto cleanup;
    }
    /* Model the refused open followed by a missing record during the parent
     * walk. Only the vanished parent is refused, so the final stat sees absence. */
    ovc_file_test_win32_refuse_attributes(names[2], ERROR_ACCESS_DENIED);
    (void)snprintf(missing_child, sizeof(missing_child), "%s/child", files[2].address);
    if (!stat_status_is(fixture.layer, &fixture.completion, missing_child,
                        OvStorage_Status_NotFound, "stat below a vanished entry")) {
        goto cleanup;
    }
    ok = 1;
cleanup:
    ovc_file_test_win32_refuse_attributes(NULL, 0);
    if (pending != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(pending);
    }
    free(wide);
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (native[i][0] != '\0' && hold_name_present(native[i]) && unlink(native[i]) != 0) {
            fprintf(stderr, "unlink of %s failed: %s\n", native[i], strerror(errno));
            ok = 0;
        }
    }
    if (!hold_fixture_close(&unscoped)) {
        ok = 0;
    }
    if (!hold_fixture_close(&fixture) || !ok) {
        return 1;
    }
    return win32_check_live_paging_file() ? 0 : 1;
}

/* Set or clear FILE_ATTRIBUTE_READONLY on `native`. */
static int hold_set_read_only(const char *native, int read_only)
{
    wchar_t *wide;
    DWORD attributes;
    BOOL set;

    wide = ovc_test_wide_path(native);
    if (wide == NULL) {
        return 0;
    }
    attributes = GetFileAttributesW(wide);
    set = attributes != INVALID_FILE_ATTRIBUTES &&
          SetFileAttributesW(wide,
                             read_only
                                 ? attributes | FILE_ATTRIBUTE_READONLY
                                 : attributes & ~(DWORD)FILE_ATTRIBUTE_READONLY);
    free(wide);
    if (!set) {
        fprintf(stderr, "changing the read-only attribute of %s failed\n",
                native);
    }
    return set != 0;
}

static void hold_release_after(void *argument)
{
    HoldRelease *release;

    release = (HoldRelease *)argument;
    ovc_sleep_ns(release->hold_ns);
    (void)CloseHandle(release->handle);
}

/* Hold `native` without sharing delete now, and let go of it
 * HOLD_TRANSIENT_NS later on a helper thread. */
static int hold_transiently(HoldRelease *release,
                            const char *native,
                            int directory)
{
    memset(release, 0, sizeof(*release));
    release->handle = hold_open(native, directory, HOLD_DENIES_DELETE);
    if (release->handle == INVALID_HANDLE_VALUE) {
        return 0;
    }
    release->hold_ns = HOLD_TRANSIENT_NS;
    if (ovc_thread_create(&release->thread, hold_release_after, release) !=
        0) {
        (void)CloseHandle(release->handle);
        fprintf(stderr, "starting the hold's release thread failed\n");
        return 0;
    }
    release->started = 1;
    return 1;
}

static void hold_release_join(HoldRelease *release)
{
    if (release->started) {
        (void)ovc_thread_join(&release->thread);
        release->started = 0;
    }
}

/* A primitive that met a transient hold waited for its release and gave up
 * before `deadline_ns`. */
static int waited_out_the_hold(uint64_t elapsed,
                               uint64_t deadline_ns,
                               const char *label)
{
    if (elapsed < HOLD_TRANSIENT_NS * 2u / 3u || elapsed >= deadline_ns) {
        fprintf(stderr,
                "%s took %llu ns; a transient hold should cost between "
                "%llu ns and the %llu ns deadline\n",
                label,
                (unsigned long long)elapsed,
                (unsigned long long)(HOLD_TRANSIENT_NS * 2u / 3u),
                (unsigned long long)deadline_ns);
        return 0;
    }
    return 1;
}

/* A primitive that met a hold outlasting `deadline_ns` waited for that
 * deadline before it reported. */
static int spent_the_deadline(uint64_t elapsed,
                              uint64_t deadline_ns,
                              const char *label)
{
    if (elapsed < deadline_ns * 3u / 4u || elapsed > deadline_ns * 5u) {
        fprintf(stderr,
                "%s reported after %llu ns; a permanent hold should cost "
                "about the %llu ns deadline\n",
                label,
                (unsigned long long)elapsed,
                (unsigned long long)deadline_ns);
        return 0;
    }
    return 1;
}

/* How many staging siblings (".ovstorage-stage.*.tmp") the fixture's
 * directory holds, or -1 when it cannot be listed. */
static int hold_staging_siblings(const HoldFixture *fixture)
{
    char pattern[OVC_TEMP_DIR_PATH_MAX + 64];
    wchar_t *wide;
    WIN32_FIND_DATAW found;
    HANDLE search;
    int count;
    int written;

    written = snprintf(pattern, sizeof(pattern), "%s\\.ovstorage-stage.*",
                       fixture->directory);
    if (written < 0 || (size_t)written >= sizeof(pattern)) {
        return -1;
    }
    wide = ovc_test_wide_path(pattern);
    if (wide == NULL) {
        return -1;
    }
    search = FindFirstFileW(wide, &found);
    free(wide);
    if (search == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
    }
    count = 0;
    do {
        ++count;
    } while (FindNextFileW(search, &found));
    (void)FindClose(search);
    return count;
}

static int completion_is_done(Completion *completion)
{
    int done;

    (void)pthread_mutex_lock(&completion->mutex);
    done = completion->done;
    (void)pthread_mutex_unlock(&completion->mutex);
    return done;
}

/* delete, an overwrite (a staging write renamed onto the held name),
 * delete_directory, and the cleanup helpers' unlink and rmdir each meet a
 * hold that does not share delete and is released after HOLD_TRANSIENT_NS,
 * and each succeeds. */
int ovstorage_c_source_win32_transient_hold_contract(void)
{
    static const uint8_t first[] = "held while it is deleted";
    static const uint8_t second[] = "published over a held destination";
    char address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char native[OVC_TEMP_DIR_PATH_MAX + 64];
    HoldFixture fixture;
    HoldRelease release;
    uint64_t started;
    uint64_t elapsed;
    int exit_code = EXIT_FAILURE;

    memset(&release, 0, sizeof(release));
    if (!hold_fixture_open(&fixture,
                           "ovstorage-c-source-cc-test-transient-hold")) {
        goto cleanup;
    }

    /* delete */
    if (!hold_paths(&fixture, "delete.bin", address, sizeof(address), native,
                    sizeof(native)) ||
        !hold_write(&fixture, address, first, sizeof(first) - 1,
                    "write before the held delete") ||
        !hold_transiently(&release, native, 0)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    completion_prepare(&fixture.completion);
    ovstorage_delete(fixture.layer, address, NULL, on_status,
                     &fixture.completion);
    completion_wait(&fixture.completion);
    elapsed = ovc_monotonic_ns() - started;
    hold_release_join(&release);
    if (!completion_succeeded("delete of a briefly held file",
                              &fixture.completion) ||
        !waited_out_the_hold(elapsed, OVC_TEST_HELD_NAME_WAIT_NS,
                             "delete of a briefly held file") ||
        !stat_status_is(fixture.layer, &fixture.completion, address,
                        OvStorage_Status_NotFound,
                        "stat after the held delete")) {
        goto cleanup;
    }

    /* write over an existing object: a rename onto the held name */
    if (!hold_paths(&fixture, "replace.bin", address, sizeof(address), native,
                    sizeof(native)) ||
        !hold_write(&fixture, address, first, sizeof(first) - 1,
                    "write before the held replace") ||
        !hold_transiently(&release, native, 0)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    if (!hold_write(&fixture, address, second, sizeof(second) - 1,
                    "write over a briefly held file")) {
        hold_release_join(&release);
        goto cleanup;
    }
    elapsed = ovc_monotonic_ns() - started;
    hold_release_join(&release);
    if (!waited_out_the_hold(elapsed, OVC_TEST_HELD_NAME_WAIT_NS,
                             "write over a briefly held file") ||
        !read_equals(fixture.layer, &fixture.completion, address, second,
                     sizeof(second) - 1, "read after the held replace")) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_delete(fixture.layer, address, NULL, on_status,
                     &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("delete after the held replace",
                              &fixture.completion)) {
        goto cleanup;
    }

    /* copy onto an existing object: the staged copy's publish meets the
     * hold, and the operation resumes from the staged copy */
    {
        char source_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
        char source_native[OVC_TEMP_DIR_PATH_MAX + 64];

        if (!hold_paths(&fixture, "copy-source.bin", source_address,
                        sizeof(source_address), source_native,
                        sizeof(source_native)) ||
            !hold_paths(&fixture, "copy-target.bin", address,
                        sizeof(address), native, sizeof(native)) ||
            !hold_write(&fixture, source_address, second, sizeof(second) - 1,
                        "write of the copy source") ||
            !hold_write(&fixture, address, first, sizeof(first) - 1,
                        "write before the held copy") ||
            !hold_transiently(&release, native, 0)) {
            goto cleanup;
        }
        started = ovc_monotonic_ns();
        completion_prepare(&fixture.completion);
        ovstorage_copy(fixture.layer, source_address, address, NULL, NULL,
                       on_info, &fixture.completion);
        completion_wait(&fixture.completion);
        elapsed = ovc_monotonic_ns() - started;
        hold_release_join(&release);
        if (!completion_succeeded("copy onto a briefly held file",
                                  &fixture.completion) ||
            !waited_out_the_hold(elapsed, OVC_TEST_HELD_NAME_WAIT_NS,
                                 "copy onto a briefly held file") ||
            !read_equals(fixture.layer, &fixture.completion, address, second,
                         sizeof(second) - 1, "read after the held copy")) {
            goto cleanup;
        }
        completion_prepare(&fixture.completion);
        ovstorage_delete(fixture.layer, address, NULL, on_status,
                         &fixture.completion);
        completion_wait(&fixture.completion);
        if (!completion_succeeded("delete after the held copy",
                                  &fixture.completion)) {
            goto cleanup;
        }
        completion_prepare(&fixture.completion);
        ovstorage_delete(fixture.layer, source_address, NULL, on_status,
                         &fixture.completion);
        completion_wait(&fixture.completion);
        if (!completion_succeeded("delete of the copy source",
                                  &fixture.completion)) {
            goto cleanup;
        }
    }

    /* delete_directory */
    if (!hold_paths(&fixture, "directory/", address, sizeof(address), native,
                    sizeof(native))) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_create_directory(fixture.layer, address, NULL, on_info,
                               &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("create_directory before the held rmdir",
                              &fixture.completion) ||
        !hold_transiently(&release, native, 1)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    completion_prepare(&fixture.completion);
    ovstorage_delete_directory(fixture.layer, address, NULL, on_status,
                               &fixture.completion);
    completion_wait(&fixture.completion);
    elapsed = ovc_monotonic_ns() - started;
    hold_release_join(&release);
    if (!completion_succeeded("delete_directory of a briefly held directory",
                              &fixture.completion) ||
        !waited_out_the_hold(elapsed, OVC_TEST_HELD_NAME_WAIT_NS,
                             "delete_directory of a briefly held directory")) {
        goto cleanup;
    }

    /* The cleanup helpers: ovc_test_remove_file and ovc_test_remove_dir. */
    if (!hold_paths(&fixture, "helper.bin", address, sizeof(address), native,
                    sizeof(native)) ||
        !hold_write(&fixture, address, first, sizeof(first) - 1,
                    "write before the helper's held unlink") ||
        !hold_transiently(&release, native, 0)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    if (unlink(native) != 0) {
        fprintf(stderr, "unlink of a briefly held file failed: %s\n",
                strerror(errno));
        hold_release_join(&release);
        goto cleanup;
    }
    elapsed = ovc_monotonic_ns() - started;
    hold_release_join(&release);
    if (!waited_out_the_hold(elapsed, OVC_TEST_HELD_NAME_WAIT_NS,
                             "unlink of a briefly held file") ||
        !hold_paths(&fixture, "helper-directory/", address, sizeof(address),
                    native, sizeof(native))) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_create_directory(fixture.layer, address, NULL, on_info,
                               &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("create_directory before the helper's held rmdir",
                              &fixture.completion) ||
        !hold_transiently(&release, native, 1)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    if (rmdir(native) != 0) {
        fprintf(stderr, "rmdir of a briefly held directory failed: %s\n",
                strerror(errno));
        hold_release_join(&release);
        goto cleanup;
    }
    elapsed = ovc_monotonic_ns() - started;
    hold_release_join(&release);
    if (!waited_out_the_hold(elapsed, OVC_TEST_HELD_NAME_WAIT_NS,
                             "rmdir of a briefly held directory")) {
        goto cleanup;
    }
    exit_code = EXIT_SUCCESS;
cleanup:
    hold_release_join(&release);
    if (!hold_fixture_close(&fixture)) {
        exit_code = EXIT_FAILURE;
    }
    return exit_code;
}

/* What the failure-log contract's sink saw. */
typedef struct FailureLog {
    pthread_mutex_t mutex;
    int matched;
    char last[512];
} FailureLog;

static int failure_log_contains(const char *text, size_t len,
                                const char *needle)
{
    size_t needle_len = strlen(needle);
    size_t index;

    for (index = 0; needle_len <= len && index <= len - needle_len; ++index) {
        if (memcmp(text + index, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static void failure_log_sink(void *sink_state,
                             OvStorage_PluginLogLevel level,
                             const char *target,
                             size_t target_len,
                             const char *message,
                             size_t message_len)
{
    static const char wanted_target[] = "ovstorage.file.win32";
    FailureLog *log = (FailureLog *)sink_state;

    if (target_len != sizeof(wanted_target) - 1 ||
        memcmp(target, wanted_target, target_len) != 0) {
        return;
    }
    (void)pthread_mutex_lock(&log->mutex);
    (void)snprintf(log->last, sizeof(log->last), "%.*s", (int)message_len,
                   message);
    if (level == OvStorage_PluginLogLevel_Debug &&
        failure_log_contains(message, message_len,
                             "open for delete: Win32 error 32") &&
        failure_log_contains(message, message_len,
                             "held_name_wait_ms (0 ms)")) {
        log->matched = 1;
    }
    (void)pthread_mutex_unlock(&log->mutex);
}

/* A delete refused by a hold that does not share delete reports the stage
 * and raw Win32 error twice: in the PermissionDenied's message and in a
 * debug line under the `ovstorage.file.win32` target. Sets the process-wide
 * plugin log routing, so the harness runs it alone. */
int ovstorage_c_source_win32_failure_log_contract(void)
{
    static const uint8_t payload[] = "held without delete sharing";
    char address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char native[OVC_TEMP_DIR_PATH_MAX + 64];
    OvStorage_PluginLogOptions options;
    OvStorage_Error error = {0};
    HoldFixture fixture;
    FailureLog log;
    HANDLE hold = INVALID_HANDLE_VALUE;
    int routed = 0;
    int exit_code = EXIT_FAILURE;

    memset(&fixture, 0, sizeof(fixture));
    memset(&log, 0, sizeof(log));
    if (pthread_mutex_init(&log.mutex, NULL) != 0) {
        return EXIT_FAILURE;
    }
    if (!hold_fixture_open_with(&fixture,
                                "ovstorage-c-source-cc-test-failure-log",
                                ", held_name_wait_ms = 0") ||
        !hold_paths(&fixture, "held.bin", address, sizeof(address), native,
                    sizeof(native)) ||
        !hold_write(&fixture, address, payload, sizeof(payload) - 1,
                    "write before the logged delete")) {
        goto cleanup;
    }
    options.level = OvStorage_PluginLogLevel_Debug;
    options.sink = failure_log_sink;
    options.sink_state = &log;
    if (ovstorage_set_plugin_log_options(&options, &error) !=
        OvStorage_Status_Ok) {
        fprintf(stderr, "routing the plugin log to the test sink failed\n");
        goto cleanup;
    }
    routed = 1;
    hold = hold_open(native, 0, HOLD_DENIES_DELETE);
    if (hold == INVALID_HANDLE_VALUE) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_delete(fixture.layer, address, NULL, on_status,
                     &fixture.completion);
    completion_wait(&fixture.completion);
    if (fixture.completion.status != OvStorage_Status_PermissionDenied ||
        strstr(fixture.completion.error_message,
               "open for delete: Win32 error 32") == NULL) {
        fprintf(stderr,
                "a delete refused by a hold returned status %d, \"%s\"; "
                "expected PermissionDenied naming open for delete and Win32 "
                "error 32\n",
                (int)fixture.completion.status,
                fixture.completion.error_message);
        goto cleanup;
    }
    (void)pthread_mutex_lock(&log.mutex);
    if (!log.matched) {
        fprintf(stderr,
                "no debug line under ovstorage.file.win32 named the stage, "
                "Win32 error and wait; last line: \"%s\"\n",
                log.last);
        (void)pthread_mutex_unlock(&log.mutex);
        goto cleanup;
    }
    (void)pthread_mutex_unlock(&log.mutex);
    exit_code = EXIT_SUCCESS;
cleanup:
    if (routed) {
        (void)ovstorage_set_plugin_log_options(NULL, &error);
    }
    ovstorage_error_clear(&error);
    if (hold != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(hold);
        completion_prepare(&fixture.completion);
        ovstorage_delete(fixture.layer, address, NULL, on_status,
                         &fixture.completion);
        completion_wait(&fixture.completion);
    }
    if (!hold_fixture_close(&fixture)) {
        exit_code = EXIT_FAILURE;
    }
    (void)pthread_mutex_destroy(&log.mutex);
    return exit_code;
}

/* A whole-object stream read that its callback holds open on its first
 * chunk, so a contract can act on the name while the reader has it open. */
typedef struct GatedStream {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    const uint8_t *expected;
    size_t expected_len;
    size_t len;
    int mismatched;
    int opened;
    int released;
    int done;
    int had_error;
} GatedStream;

static void on_gated_stream(OvStorage_Bytes chunk,
                            const OvStorage_Error *error,
                            bool done,
                            void *user_data)
{
    GatedStream *stream = (GatedStream *)user_data;

    (void)pthread_mutex_lock(&stream->mutex);
    if (chunk.data != NULL && chunk.len > 0) {
        /* Every chunk is the payload at its running offset. */
        if (stream->len > stream->expected_len ||
            chunk.len > stream->expected_len - stream->len ||
            memcmp(chunk.data, stream->expected + stream->len, chunk.len) !=
                0) {
            stream->mismatched = 1;
        }
        stream->len += chunk.len;
    }
    stream->had_error |= error != NULL;
    if (!stream->opened) {
        stream->opened = 1;
        (void)pthread_cond_signal(&stream->changed);
        while (!stream->released) {
            (void)pthread_cond_wait(&stream->changed, &stream->mutex);
        }
    }
    if (done) {
        stream->done = 1;
        (void)pthread_cond_signal(&stream->changed);
    }
    (void)pthread_mutex_unlock(&stream->mutex);
}

/* Start a stream read of `address` and return once its first chunk has
 * arrived: the file is open in the reader until gated_stream_finish. */
static void gated_stream_start(GatedStream *stream,
                               OvStorage_LayerHandle *layer,
                               const char *address)
{
    (void)pthread_mutex_lock(&stream->mutex);
    stream->len = 0;
    stream->mismatched = 0;
    stream->opened = 0;
    stream->released = 0;
    stream->done = 0;
    stream->had_error = 0;
    (void)pthread_mutex_unlock(&stream->mutex);
    ovstorage_read_stream(layer, address, NULL, NULL, on_gated_stream, stream);
    (void)pthread_mutex_lock(&stream->mutex);
    while (!stream->opened && !stream->done) {
        (void)pthread_cond_wait(&stream->changed, &stream->mutex);
    }
    (void)pthread_mutex_unlock(&stream->mutex);
}

/* Let the stream read on, wait for its end, and report whether it read
 * exactly the `expected` bytes the stream was set up with, without an
 * error. */
static int gated_stream_finish(GatedStream *stream, size_t expected)
{
    int ok;

    (void)pthread_mutex_lock(&stream->mutex);
    stream->released = 1;
    (void)pthread_cond_signal(&stream->changed);
    while (!stream->done) {
        (void)pthread_cond_wait(&stream->changed, &stream->mutex);
    }
    ok = !stream->had_error && !stream->mismatched && stream->len == expected &&
         expected == stream->expected_len;
    (void)pthread_mutex_unlock(&stream->mutex);
    return ok;
}

/* FILE_PROCESS_IDS_USING_FILE_INFORMATION and the NtQueryInformationFile
 * class that fills it, spelled out so no DDK header is needed. */
#define READ_PIN_PROCESS_IDS_USING_FILE 47
typedef struct ReadPinIoStatus {
    ULONG_PTR status;
    ULONG_PTR information;
} ReadPinIoStatus;
typedef LONG(NTAPI *ReadPinQueryFile)(HANDLE, ReadPinIoStatus *, void *,
                                      ULONG, int);

/* Whether process `pid` has `native` open, by the file system's own list
 * of the processes using it; -1 when the list cannot be read. */
static int read_pin_process_uses(const char *native, DWORD pid)
{
    struct {
        ULONG count;
        ULONG_PTR ids[256];
    } list;
    ReadPinIoStatus io_status;
    ReadPinQueryFile query;
    HMODULE ntdll;
    wchar_t *wide;
    HANDLE handle;
    LONG status;
    ULONG index;

    ntdll = GetModuleHandleW(L"ntdll.dll");
    query = ntdll == NULL ? NULL
                          : (ReadPinQueryFile)(void (*)(void))GetProcAddress(
                                ntdll, "NtQueryInformationFile");
    wide = ovc_test_wide_path(native);
    if (query == NULL || wide == NULL) {
        free(wide);
        return -1;
    }
    handle = CreateFileW(wide, FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, 0, NULL);
    free(wide);
    if (handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    memset(&list, 0, sizeof(list));
    status = query(handle, &io_status, &list, (ULONG)sizeof(list),
                   READ_PIN_PROCESS_IDS_USING_FILE);
    (void)CloseHandle(handle);
    if (status < 0) {
        return -1;
    }
    for (index = 0; index < list.count && index < 256u; ++index) {
        if (list.ids[index] == (ULONG_PTR)pid) {
            return 1;
        }
    }
    return 0;
}

/* Start a long-lived child that inherits every inheritable handle of this
 * process, as any host that starts a process with handle inheritance does
 * (std::process::Command, CreateProcess with bInheritHandles). */
static int read_pin_spawn_inheriting_child(PROCESS_INFORMATION *child)
{
    wchar_t command[] = L"ping.exe -n 60 127.0.0.1";
    STARTUPINFOW startup;

    memset(&startup, 0, sizeof(startup));
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    memset(child, 0, sizeof(*child));
    if (!CreateProcessW(NULL, command, NULL, NULL, TRUE, CREATE_NO_WINDOW,
                        NULL, NULL, &startup, child)) {
        fprintf(stderr, "starting the inheriting child failed: Win32 error "
                        "%lu\n",
                (unsigned long)GetLastError());
        return 0;
    }
    return 1;
}

static void read_pin_stop_child(PROCESS_INFORMATION *child)
{
    if (child->hProcess != NULL) {
        (void)TerminateProcess(child->hProcess, 0);
        (void)WaitForSingleObject(child->hProcess, 10000);
        (void)CloseHandle(child->hProcess);
        (void)CloseHandle(child->hThread);
    }
    memset(child, 0, sizeof(*child));
}

/* A reader never pins the name it reads. While a whole-object stream read
 * has the file open (the local delegate the file backend hands the host):
 * - the name is deleted at once, with held_name_wait_ms = 0, and is gone,
 *   and the reader still reads every byte it opened;
 * - a child process started with handle inheritance does not get the
 *   reader's handle, so once the read ends the child has nothing open on
 *   the file, however long it runs. An inherited handle would keep the
 *   file open, and refuse every delete or rename of the name, for the
 *   child's lifetime. */
int ovstorage_c_source_win32_read_does_not_pin_the_name_contract(void)
{
    enum { READ_PIN_LEN = 3 * 64 * 1024 + 17 };
    char address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char native[OVC_TEMP_DIR_PATH_MAX + 64];
    HoldFixture fixture;
    GatedStream stream;
    PROCESS_INFORMATION child;
    uint8_t *payload;
    size_t index;
    int stream_initialized = 0;
    int uses;
    int exit_code = EXIT_FAILURE;

    memset(&child, 0, sizeof(child));
    memset(&stream, 0, sizeof(stream));
    memset(&fixture, 0, sizeof(fixture));
    payload = (uint8_t *)malloc(READ_PIN_LEN);
    if (payload == NULL ||
        !hold_fixture_open_with(&fixture, "ovstorage-c-source-cc-test-read-pin",
                                ", held_name_wait_ms = 0")) {
        goto cleanup;
    }
    for (index = 0; index < READ_PIN_LEN; ++index) {
        payload[index] = (uint8_t)(index % 251u);
    }
    if (pthread_mutex_init(&stream.mutex, NULL) != 0 ||
        pthread_cond_init(&stream.changed, NULL) != 0) {
        goto cleanup;
    }
    stream_initialized = 1;
    stream.expected = payload;
    stream.expected_len = READ_PIN_LEN;
    if (!hold_paths(&fixture, "read.bin", address, sizeof(address), native,
                    sizeof(native)) ||
        !hold_write(&fixture, address, payload, READ_PIN_LEN,
                    "write of the object to read")) {
        goto cleanup;
    }

    /* A child started while the read has the file open. */
    gated_stream_start(&stream, fixture.layer, address);
    if (!read_pin_spawn_inheriting_child(&child)) {
        (void)gated_stream_finish(&stream, READ_PIN_LEN);
        goto cleanup;
    }
    if (!gated_stream_finish(&stream, READ_PIN_LEN)) {
        fprintf(stderr, "the stream read beside the child failed\n");
        goto cleanup;
    }
    uses = read_pin_process_uses(native, child.dwProcessId);
    if (uses == 0 &&
        WaitForSingleObject(child.hProcess, 0) != WAIT_TIMEOUT) {
        fprintf(stderr, "the inheriting child exited before the check, so "
                        "it shows nothing\n");
        goto cleanup;
    }
    if (uses != 0) {
        fprintf(stderr,
                uses > 0 ? "a child started during a read still has the "
                           "file open after the read ended: it inherited "
                           "the reader's handle\n"
                         : "the processes using the read file could not be "
                           "listed\n");
        goto cleanup;
    }
    read_pin_stop_child(&child);

    /* Positive control: the check sees an inherited handle. A handle this
     * contract opens inheritable, held across a child's start and then
     * closed here, is still listed for the child. */
    {
        SECURITY_ATTRIBUTES inheritable;
        wchar_t *wide;
        HANDLE handle;

        inheritable.nLength = sizeof(inheritable);
        inheritable.lpSecurityDescriptor = NULL;
        inheritable.bInheritHandle = TRUE;
        wide = ovc_test_wide_path(native);
        handle = wide == NULL
                     ? INVALID_HANDLE_VALUE
                     : CreateFileW(wide, GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE |
                                       FILE_SHARE_DELETE,
                                   &inheritable, OPEN_EXISTING, 0, NULL);
        free(wide);
        if (handle == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "opening the positive control's inheritable "
                            "handle failed\n");
            goto cleanup;
        }
        if (!read_pin_spawn_inheriting_child(&child)) {
            (void)CloseHandle(handle);
            goto cleanup;
        }
        (void)CloseHandle(handle);
        if (read_pin_process_uses(native, child.dwProcessId) != 1) {
            fprintf(stderr, "the check did not see a handle the child "
                            "inherited; it cannot vouch for the reader\n");
            goto cleanup;
        }
        read_pin_stop_child(&child);
    }

    /* The name deleted while the read has the file open. */
    gated_stream_start(&stream, fixture.layer, address);
    completion_prepare(&fixture.completion);
    ovstorage_delete(fixture.layer, address, NULL, on_status,
                     &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("delete of a file a read has open",
                              &fixture.completion)) {
        (void)gated_stream_finish(&stream, READ_PIN_LEN);
        goto cleanup;
    }
    if (hold_name_present(native)) {
        fprintf(stderr, "a file deleted during a read is still in its "
                        "directory\n");
        (void)gated_stream_finish(&stream, READ_PIN_LEN);
        goto cleanup;
    }
    if (!gated_stream_finish(&stream, READ_PIN_LEN)) {
        fprintf(stderr, "the read did not finish the bytes it opened after "
                        "its name was deleted\n");
        goto cleanup;
    }
    exit_code = EXIT_SUCCESS;
cleanup:
    read_pin_stop_child(&child);
    if (stream_initialized) {
        (void)pthread_cond_destroy(&stream.changed);
        (void)pthread_mutex_destroy(&stream.mutex);
    }
    free(payload);
    if (!hold_fixture_close(&fixture)) {
        exit_code = EXIT_FAILURE;
    }
    return exit_code;
}

/* A holder that shares delete, the way a scanner holds a file, blocks
 * nothing. With the hold still open: delete removes the name at once (it is
 * not left delete-pending) and the same name can be written again; a write
 * over a held destination publishes; a rename onto a held destination
 * replaces it; the cleanup helper's unlink removes the name; and the
 * directory that held the deleted names is empty, so delete_directory and
 * the helper's rmdir succeed. Nothing here waits, so nothing is timed. */
int ovstorage_c_source_win32_shared_delete_hold_contract(void)
{
    static const uint8_t first[] = "held by a scanner";
    static const uint8_t second[] = "written again while the scan holds";
    char directory_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char directory_native[OVC_TEMP_DIR_PATH_MAX + 64];
    char address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char native[OVC_TEMP_DIR_PATH_MAX + 64];
    char source_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char source_native[OVC_TEMP_DIR_PATH_MAX + 64];
    HoldFixture fixture;
    HANDLE holds[4] = {INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE,
                       INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE};
    unsigned fallbacks;
    size_t index;
    int exit_code = EXIT_FAILURE;

    if (!hold_fixture_open(&fixture,
                           "ovstorage-c-source-cc-test-shared-hold")) {
        goto cleanup;
    }
    if (!hold_paths(&fixture, "scanned/", directory_address,
                    sizeof(directory_address), directory_native,
                    sizeof(directory_native))) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_create_directory(fixture.layer, directory_address, NULL, on_info,
                               &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("create_directory for the scanned files",
                              &fixture.completion)) {
        goto cleanup;
    }

    /* delete, then the same name written again, all while held */
    if (!hold_paths(&fixture, "scanned/deleted.bin", address, sizeof(address),
                    native, sizeof(native)) ||
        !hold_write(&fixture, address, first, sizeof(first) - 1,
                    "write before the scanned delete")) {
        goto cleanup;
    }
    holds[0] = hold_open(native, 0, HOLD_SHARES_DELETE);
    if (holds[0] == INVALID_HANDLE_VALUE) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_delete(fixture.layer, address, NULL, on_status,
                     &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("delete of a file a scanner holds",
                              &fixture.completion)) {
        goto cleanup;
    }
    if (hold_name_present(native)) {
        fprintf(stderr,
                "a deleted file a scanner holds is still in its directory; "
                "the delete did not use POSIX semantics\n");
        goto cleanup;
    }
    if (!hold_write(&fixture, address, second, sizeof(second) - 1,
                    "write to a deleted name a scanner still holds") ||
        !read_equals(fixture.layer, &fixture.completion, address, second,
                     sizeof(second) - 1, "read of the name written again")) {
        goto cleanup;
    }

    /* a write over the held file, then a rename onto it */
    holds[1] = hold_open(native, 0, HOLD_SHARES_DELETE);
    if (holds[1] == INVALID_HANDLE_VALUE ||
        !hold_write(&fixture, address, first, sizeof(first) - 1,
                    "write over a file a scanner holds") ||
        !read_equals(fixture.layer, &fixture.completion, address, first,
                     sizeof(first) - 1, "read after the scanned replace")) {
        goto cleanup;
    }
    holds[2] = hold_open(native, 0, HOLD_SHARES_DELETE);
    if (holds[2] == INVALID_HANDLE_VALUE ||
        !hold_paths(&fixture, "scanned/source.bin", source_address,
                    sizeof(source_address), source_native,
                    sizeof(source_native)) ||
        !hold_write(&fixture, source_address, second, sizeof(second) - 1,
                    "write of the rename source")) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_rename(fixture.layer, source_address, address, NULL, NULL,
                     on_status, &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("rename onto a file a scanner holds",
                              &fixture.completion) ||
        !read_equals(fixture.layer, &fixture.completion, address, second,
                     sizeof(second) - 1, "read after the scanned rename")) {
        goto cleanup;
    }

    /* the cleanup helper's unlink, with the last name still held */
    holds[3] = hold_open(native, 0, HOLD_SHARES_DELETE);
    if (holds[3] == INVALID_HANDLE_VALUE) {
        goto cleanup;
    }
    fallbacks = ovc_win32_posix_fallbacks_for_testing;
    if (unlink(native) != 0) {
        fprintf(stderr, "unlink of a file a scanner holds failed: %s\n",
                strerror(errno));
        goto cleanup;
    }
    if (ovc_win32_posix_fallbacks_for_testing != fallbacks) {
        fprintf(stderr, "the helper's unlink fell back to DeleteFileW; the "
                        "POSIX-semantics delete did not run\n");
        goto cleanup;
    }
    if (hold_name_present(native) || hold_name_present(source_native)) {
        fprintf(stderr,
                "an unlinked file a scanner holds is still in its "
                "directory\n");
        goto cleanup;
    }

    /* Every name in the directory is gone though four handles are still
     * open on the files they named, so the directory is empty. */
    completion_prepare(&fixture.completion);
    ovstorage_delete_directory(fixture.layer, directory_address, NULL,
                               on_status, &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("delete_directory beside held deleted files",
                              &fixture.completion)) {
        goto cleanup;
    }
    exit_code = EXIT_SUCCESS;
cleanup:
    for (index = 0; index < sizeof(holds) / sizeof(holds[0]); ++index) {
        if (holds[index] != INVALID_HANDLE_VALUE) {
            (void)CloseHandle(holds[index]);
        }
    }
    if (!hold_fixture_close(&fixture)) {
        exit_code = EXIT_FAILURE;
    }
    return exit_code;
}

/* Whether the thread's last primitive failure record (win32_file_primitives.h)
 * names `stage`, `error_code` and, when `expired`, a deadline that ended the
 * wait, and its rendering contains `rendered`. Reports a mismatch under
 * `label`. */
static int failure_recorded(const char *label,
                            unsigned stage,
                            DWORD error_code,
                            int expired,
                            const char *rendered)
{
    ovc_win32_failure failure;
    char text[256];

    failure = ovc_win32_last_failure();
    (void)ovc_win32_failure_format(&failure, text, sizeof(text));
    if (failure.stage != stage || failure.error_code != error_code ||
        (failure.deadline_expired != 0) != (expired != 0) ||
        strstr(text, rendered) == NULL) {
        fprintf(stderr,
                "%s recorded \"%s\" (stage %u, deadline %s); expected stage "
                "%u, Win32 error %lu, deadline %s, containing \"%s\"\n",
                label, text, failure.stage,
                failure.deadline_expired ? "expired" : "not expired", stage,
                (unsigned long)error_code, expired ? "expired" : "not expired",
                rendered);
        return 0;
    }
    return 1;
}

/* The DeleteFileW / RemoveDirectoryW / MoveFileExW fallback, reached through
 * the test seam that makes this thread's POSIX attempts report the
 * information classes as unsupported (win32_file_primitives.h), and counted
 * by it. A name a scanner holds is still deleted, and gone once the scanner
 * closes; a hold that does not share delete and is released in time is
 * waited out, on delete and on a rename onto the held name; and one that
 * outlasts the caller's deadline, on a file or on a directory, is reported as
 * EACCES once the deadline passes. The same permanent holds on the POSIX path
 * are reported the same way. */
int ovstorage_c_source_win32_fallback_hold_contract(void)
{
    static const uint8_t payload[] = "removed the classic way";
    char address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char native[OVC_TEMP_DIR_PATH_MAX + 64];
    char source_native[OVC_TEMP_DIR_PATH_MAX + 64];
    char source_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    HoldFixture fixture;
    HoldRelease release;
    HANDLE hold = INVALID_HANDLE_VALUE;
    char directory_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char directory_native[OVC_TEMP_DIR_PATH_MAX + 64];
    wchar_t *wide = NULL;
    wchar_t *source_wide = NULL;
    wchar_t *directory_wide = NULL;
    uint64_t started;
    uint64_t elapsed;
    unsigned fallbacks;
    DWORD error_code;
    int pass;
    int exit_code = EXIT_FAILURE;

    memset(&release, 0, sizeof(release));
    if (!hold_fixture_open(&fixture,
                           "ovstorage-c-source-cc-test-fallback-hold") ||
        !hold_paths(&fixture, "classic.bin", address, sizeof(address), native,
                    sizeof(native)) ||
        !hold_paths(&fixture, "classic-source.bin", source_address,
                    sizeof(source_address), source_native,
                    sizeof(source_native))) {
        goto cleanup;
    }
    wide = ovc_test_wide_path(native);
    source_wide = ovc_test_wide_path(source_native);
    if (wide == NULL || source_wide == NULL) {
        goto cleanup;
    }
    ovc_win32_posix_semantics_disabled_for_testing = 1;
    fallbacks = ovc_win32_posix_fallbacks_for_testing;

    /* A scanner's hold: the classic delete succeeds, and the name is gone
     * once the scanner closes. */
    if (!hold_write(&fixture, address, payload, sizeof(payload) - 1,
                    "write before the classic delete")) {
        goto cleanup;
    }
    hold = hold_open(native, 0, HOLD_SHARES_DELETE);
    if (hold == INVALID_HANDLE_VALUE) {
        goto cleanup;
    }
    if (!ovc_win32_delete_file(wide, ovc_win32_transient_deadline_after(
                                         HOLD_DIRECT_DEADLINE_NS))) {
        fprintf(stderr, "the classic delete of a scanned file failed: "
                        "Win32 error %lu\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (ovc_win32_posix_fallbacks_for_testing == fallbacks) {
        fprintf(stderr, "the delete did not fall back; the test seam did "
                        "not reach the DeleteFileW fallback\n");
        goto cleanup;
    }
    (void)CloseHandle(hold);
    hold = INVALID_HANDLE_VALUE;
    if (hold_name_present(native)) {
        fprintf(stderr, "a deleted name outlived its last handle\n");
        goto cleanup;
    }

    /* A transient hold that does not share delete, on delete and on a
     * rename onto the held name, is waited out. */
    if (!hold_write(&fixture, address, payload, sizeof(payload) - 1,
                    "write before the classic held delete") ||
        !hold_transiently(&release, native, 0)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    if (!ovc_win32_delete_file(wide, ovc_win32_transient_deadline_after(
                                         OVC_TEST_HELD_NAME_WAIT_NS))) {
        fprintf(stderr, "the classic delete of a briefly held file failed: "
                        "Win32 error %lu\n",
                (unsigned long)GetLastError());
        hold_release_join(&release);
        goto cleanup;
    }
    elapsed = ovc_monotonic_ns() - started;
    hold_release_join(&release);
    if (!waited_out_the_hold(elapsed, OVC_TEST_HELD_NAME_WAIT_NS,
                             "classic delete of a briefly held file")) {
        goto cleanup;
    }
    if (!hold_write(&fixture, address, payload, sizeof(payload) - 1,
                    "write of the classic rename destination") ||
        !hold_write(&fixture, source_address, payload, sizeof(payload) - 1,
                    "write of the classic rename source") ||
        !hold_transiently(&release, native, 0)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    if (!ovc_win32_move_file(source_wide, wide, MOVEFILE_REPLACE_EXISTING,
                             ovc_win32_transient_deadline_after(
                                 OVC_TEST_HELD_NAME_WAIT_NS))) {
        fprintf(stderr, "the classic rename onto a briefly held file failed: "
                        "Win32 error %lu\n",
                (unsigned long)GetLastError());
        hold_release_join(&release);
        goto cleanup;
    }
    elapsed = ovc_monotonic_ns() - started;
    hold_release_join(&release);
    if (!waited_out_the_hold(elapsed, OVC_TEST_HELD_NAME_WAIT_NS,
                             "classic rename onto a briefly held file")) {
        goto cleanup;
    }
    if (ovc_win32_posix_fallbacks_for_testing < fallbacks + 3u) {
        fprintf(stderr, "%u of the three calls fell back to the classic "
                        "Win32 functions\n",
                ovc_win32_posix_fallbacks_for_testing - fallbacks);
        goto cleanup;
    }

    /* A permanent hold is reported at the caller's deadline: first on the
     * fallback, then on the POSIX path. */
    hold = hold_open(native, 0, HOLD_DENIES_DELETE);
    if (hold == INVALID_HANDLE_VALUE) {
        goto cleanup;
    }
    for (pass = 0; pass < 2; ++pass) {
        const char *label;

        label = pass == 0 ? "classic delete of a held file"
                          : "POSIX delete of a held file";
        ovc_win32_posix_semantics_disabled_for_testing = pass == 0;
        fallbacks = ovc_win32_posix_fallbacks_for_testing;
        started = ovc_monotonic_ns();
        if (ovc_win32_delete_file(wide, ovc_win32_transient_deadline_after(
                                            HOLD_DIRECT_DEADLINE_NS))) {
            fprintf(stderr, "%s succeeded\n", label);
            goto cleanup;
        }
        error_code = GetLastError();
        elapsed = ovc_monotonic_ns() - started;
        if (ovc_win32_errno_for(error_code) != EACCES) {
            fprintf(stderr, "%s reported Win32 error %lu instead of a "
                            "sharing or access denial\n",
                    label, (unsigned long)error_code);
            goto cleanup;
        }
        if (!spent_the_deadline(elapsed, HOLD_DIRECT_DEADLINE_NS, label)) {
            goto cleanup;
        }
        if ((ovc_win32_posix_fallbacks_for_testing != fallbacks) !=
            (pass == 0)) {
            fprintf(stderr, "%s %s\n", label,
                    pass == 0 ? "did not fall back"
                              : "fell back to DeleteFileW");
            goto cleanup;
        }
        if (!failure_recorded(label,
                              pass == 0 ? OVC_WIN32_STAGE_DELETE_FILE
                                        : OVC_WIN32_STAGE_OPEN_FOR_DELETE,
                              error_code,
                              1,
                              pass == 0 ? "DeleteFileW: Win32 error"
                                        : "open for delete: Win32 error")) {
            goto cleanup;
        }
    }
    (void)CloseHandle(hold);
    hold = INVALID_HANDLE_VALUE;
    if (!ovc_win32_delete_file(wide, ovc_win32_transient_deadline_after(
                                         OVC_TEST_HELD_NAME_WAIT_NS))) {
        fprintf(stderr, "deleting the file once the hold is gone failed\n");
        goto cleanup;
    }

    /* The same for a directory: a permanent hold on it is reported at the
     * caller's deadline by the RemoveDirectoryW fallback and by the POSIX
     * path, and it is removed once the hold is gone. */
    if (!hold_paths(&fixture, "classic-directory/", directory_address,
                    sizeof(directory_address), directory_native,
                    sizeof(directory_native))) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_create_directory(fixture.layer, directory_address, NULL,
                               on_info, &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("create_directory before the permanent hold",
                              &fixture.completion)) {
        goto cleanup;
    }
    directory_wide = ovc_test_wide_path(directory_native);
    if (directory_wide == NULL) {
        goto cleanup;
    }
    hold = hold_open(directory_native, 1, HOLD_DENIES_DELETE);
    if (hold == INVALID_HANDLE_VALUE) {
        goto cleanup;
    }
    for (pass = 0; pass < 2; ++pass) {
        const char *label;

        label = pass == 0 ? "classic rmdir of a held directory"
                          : "POSIX rmdir of a held directory";
        ovc_win32_posix_semantics_disabled_for_testing = pass == 0;
        fallbacks = ovc_win32_posix_fallbacks_for_testing;
        started = ovc_monotonic_ns();
        if (ovc_win32_remove_directory(
                directory_wide,
                ovc_win32_transient_deadline_after(HOLD_DIRECT_DEADLINE_NS))) {
            fprintf(stderr, "%s succeeded\n", label);
            goto cleanup;
        }
        error_code = GetLastError();
        elapsed = ovc_monotonic_ns() - started;
        if (ovc_win32_errno_for(error_code) != EACCES) {
            fprintf(stderr, "%s reported Win32 error %lu instead of a "
                            "sharing or access denial\n",
                    label, (unsigned long)error_code);
            goto cleanup;
        }
        if (!spent_the_deadline(elapsed, HOLD_DIRECT_DEADLINE_NS, label)) {
            goto cleanup;
        }
        if ((ovc_win32_posix_fallbacks_for_testing != fallbacks) !=
            (pass == 0)) {
            fprintf(stderr, "%s %s\n", label,
                    pass == 0 ? "did not fall back"
                              : "fell back to RemoveDirectoryW");
            goto cleanup;
        }
    }
    ovc_win32_posix_semantics_disabled_for_testing = 0;
    (void)CloseHandle(hold);
    hold = INVALID_HANDLE_VALUE;
    if (!ovc_win32_remove_directory(directory_wide,
                                    ovc_win32_transient_deadline_after(
                                        OVC_TEST_HELD_NAME_WAIT_NS)) ||
        hold_name_present(directory_native)) {
        fprintf(stderr, "removing the directory once the hold is gone "
                        "failed\n");
        goto cleanup;
    }

    /* The classification of SetFileInformationByHandle's answer: each code
     * that means "this information class is unsupported here" falls back,
     * on delete and on rename; any other failure is reported as it stands. */
    ovc_win32_posix_semantics_disabled_for_testing = 0;
    for (pass = 0; pass < 3; ++pass) {
        static const DWORD unsupported[3] = {
            ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
            ERROR_INVALID_FUNCTION};

        if (!hold_write(&fixture, address, payload, sizeof(payload) - 1,
                        "write before the classified delete")) {
            goto cleanup;
        }
        fallbacks = ovc_win32_posix_fallbacks_for_testing;
        ovc_win32_posix_injected_error_for_testing = unsupported[pass];
        if (!ovc_win32_delete_file(wide, 0) ||
            ovc_win32_posix_fallbacks_for_testing != fallbacks + 1u ||
            hold_name_present(native)) {
            fprintf(stderr, "Win32 error %lu from FileDispositionInfoEx did "
                            "not fall back to DeleteFileW\n",
                    (unsigned long)unsupported[pass]);
            goto cleanup;
        }
        ovc_win32_posix_injected_error_for_testing = ERROR_SUCCESS;
        if (!hold_write(&fixture, source_address, payload,
                        sizeof(payload) - 1,
                        "write before the classified rename")) {
            goto cleanup;
        }
        ovc_win32_posix_injected_error_for_testing = unsupported[pass];
        if (!ovc_win32_move_file(source_wide, wide, MOVEFILE_REPLACE_EXISTING,
                                 0) ||
            ovc_win32_posix_fallbacks_for_testing != fallbacks + 2u ||
            hold_name_present(source_native) || !hold_name_present(native)) {
            fprintf(stderr, "Win32 error %lu from FileRenameInfoEx did not "
                            "fall back to MoveFileExW\n",
                    (unsigned long)unsupported[pass]);
            goto cleanup;
        }
        ovc_win32_posix_injected_error_for_testing = ERROR_SUCCESS;
    }
    fallbacks = ovc_win32_posix_fallbacks_for_testing;
    ovc_win32_posix_injected_error_for_testing = ERROR_DISK_FULL;
    if (ovc_win32_delete_file(wide, 0) ||
        GetLastError() != ERROR_DISK_FULL ||
        ovc_win32_posix_fallbacks_for_testing != fallbacks ||
        !hold_name_present(native)) {
        fprintf(stderr, "an ordinary FileDispositionInfoEx failure fell back "
                        "or was not reported as it stands\n");
        goto cleanup;
    }
    if (!failure_recorded("an ordinary FileDispositionInfoEx failure",
                          OVC_WIN32_STAGE_DISPOSITION_EX,
                          ERROR_DISK_FULL,
                          0,
                          "FileDispositionInfoEx: Win32 error 112")) {
        goto cleanup;
    }
    /* A classic call that an unsupported answer led to, and that then
     * fails, names both: the read-only attribute lets the open for delete
     * through and refuses DeleteFileW at once. */
    ovc_win32_posix_injected_error_for_testing = ERROR_NOT_SUPPORTED;
    if (!SetFileAttributesW(wide, FILE_ATTRIBUTE_READONLY) ||
        ovc_win32_delete_file(wide, 0) ||
        ovc_win32_last_failure().fallback_code != ERROR_NOT_SUPPORTED ||
        !failure_recorded("a classic delete after an unsupported answer",
                          OVC_WIN32_STAGE_DELETE_FILE,
                          ERROR_ACCESS_DENIED,
                          0,
                          "DeleteFileW: Win32 error 5; fallback from Win32 "
                          "error 50")) {
        fprintf(stderr, "a failed classic delete did not record the "
                        "unsupported answer that led to it\n");
        (void)SetFileAttributesW(wide, FILE_ATTRIBUTE_NORMAL);
        goto cleanup;
    }
    if (!SetFileAttributesW(wide, FILE_ATTRIBUTE_NORMAL)) {
        goto cleanup;
    }
    ovc_win32_posix_injected_error_for_testing = ERROR_SUCCESS;
    if (!hold_write(&fixture, source_address, payload, sizeof(payload) - 1,
                    "write before the refused rename")) {
        goto cleanup;
    }
    ovc_win32_posix_injected_error_for_testing = ERROR_ACCESS_DENIED;
    if (ovc_win32_move_file(source_wide, wide, MOVEFILE_REPLACE_EXISTING, 0) ||
        !failure_recorded("a refused FileRenameInfoEx",
                          OVC_WIN32_STAGE_RENAME_EX,
                          ERROR_ACCESS_DENIED,
                          0,
                          "FileRenameInfoEx: Win32 error 5")) {
        goto cleanup;
    }
    ovc_win32_posix_injected_error_for_testing = ERROR_SUCCESS;
    if (!ovc_win32_delete_file(wide, 0) ||
        !ovc_win32_delete_file(source_wide, 0)) {
        fprintf(stderr, "deleting the classified files failed\n");
        goto cleanup;
    }
    exit_code = EXIT_SUCCESS;
cleanup:
    ovc_win32_posix_semantics_disabled_for_testing = 0;
    ovc_win32_posix_injected_error_for_testing = ERROR_SUCCESS;
    hold_release_join(&release);
    if (hold != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(hold);
    }
    free(directory_wide);
    free(source_wide);
    free(wide);
    if (!hold_fixture_close(&fixture)) {
        exit_code = EXIT_FAILURE;
    }
    return exit_code;
}

/* The most workers any contract below occupies at once. */
#define HOLD_MAX_WORKERS 32u

/* How many unheld writes measure the bystander write's own cost. */
#define HOLD_UNHELD_WRITE_SAMPLES 5u

/* The permanent-hold contract's connection waits this long for a held name
 * (`held_name_wait_ms`): long against a write's cost, so the bystander
 * finishes well inside it, and short for a test. */
#define HOLD_BACKEND_WAIT_MS 2000
#define HOLD_BACKEND_WAIT_CONFIG ", held_name_wait_ms = 2000"
#define HOLD_BACKEND_WAIT_NS (UINT64_C(2000) * UINT64_C(1000000))

/* Timestamp a ready task without blocking a runtime worker. */
static void hold_runtime_probe(void *argument)
{
    on_status(OvStorage_Status_Ok, NULL, argument);
}

/* Remove a prepared held-delete or bystander file after releasing holds. */
static int hold_cleanup_file(HoldFixture *fixture, const char *address)
{
    completion_prepare(&fixture->completion);
    ovstorage_delete(fixture->layer, address, NULL, on_status,
                     &fixture->completion);
    completion_wait(&fixture->completion);
    return fixture->completion.status == OvStorage_Status_NotFound ||
           completion_succeeded("permanent-hold cleanup", &fixture->completion);
}

/* A hold that refuses delete is waited out until the caller's bound: the
 * connection's held_name_wait_ms (HOLD_BACKEND_WAIT_MS here), after which
 * delete reports the hold as PermissionDenied, or the caller's cancel, which
 * reports Cancelled at once. While one held delete per runtime worker waits,
 * a write to another name in the same layer completes before any of them
 * ends: the waits hold neither the layer mutex nor a worker. (A wait that
 * slept on its worker left such a write queued, which is the 1.35 s stall a
 * two-worker cc-test process showed on a Defender runner.) A write
 * held at publish and cancelled between attempts leaves no staged sibling. A
 * denial the target's own attributes explain -- a read-only file, a write
 * published onto an existing directory -- is reported at once rather than
 * waited out. */
int ovstorage_c_source_win32_permanent_hold_contract(void)
{
    static const uint8_t payload[] = "held for longer than the deadline";
    static const uint8_t other_payload[] = "never published";
    char address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char file_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char other_address[3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char held_addresses[HOLD_MAX_WORKERS][3 * OVC_TEMP_DIR_PATH_MAX + 128];
    char native[OVC_TEMP_DIR_PATH_MAX + 64];
    char other_native[OVC_TEMP_DIR_PATH_MAX + 64];
    char name[64];
    OvStorage_WriteOptions write_options = {0};
    HoldFixture fixture;
    Completion bystander;
    Completion probes[2];
    Completion deletes[HOLD_MAX_WORKERS];
    HANDLE holds[HOLD_MAX_WORKERS];
    uint32_t workers;
    uint32_t index;
    uint32_t initialized = 0;
    uint32_t prepared_files = 0;
    uint32_t initialized_probes = 0;
    uint32_t issued_probes = 0;
    uint64_t started;
    uint64_t elapsed;
    uint64_t observer_elapsed;
    uint64_t unheld_write_ns = 0;
    uint64_t bystander_started;
    uint64_t bystander_elapsed;
    int bystander_initialized = 0;
    int bystander_written = 0;
    int pending_after_bystander;
    OvStorage_CancelToken *cancel = NULL;
    OvStorage_CancelToken *delete_cancels[HOLD_MAX_WORKERS] = {NULL};
    uint32_t issued = 0;
    int exit_code = EXIT_FAILURE;

    for (index = 0; index < HOLD_MAX_WORKERS; ++index) {
        holds[index] = INVALID_HANDLE_VALUE;
    }
    if (!hold_fixture_open_with(&fixture,
                                "ovstorage-c-source-cc-test-permanent-hold",
                                HOLD_BACKEND_WAIT_CONFIG)) {
        goto cleanup;
    }
    if (!completion_init(&bystander)) {
        goto cleanup;
    }
    bystander_initialized = 1;
    for (index = 0; index < 2; ++index) {
        if (!completion_init(&probes[index])) {
            goto cleanup;
        }
        ++initialized_probes;
    }
    workers = ovc_runtime_worker_count();
    if (workers == 0 || workers > HOLD_MAX_WORKERS) {
        fprintf(stderr, "the runtime has %lu workers; this contract covers "
                        "1 to %u\n",
                (unsigned long)workers, HOLD_MAX_WORKERS);
        goto cleanup;
    }
    if (!hold_paths(&fixture, "bystander.bin", other_address,
                    sizeof(other_address), other_native,
                    sizeof(other_native))) {
        goto cleanup;
    }
    /* What the bystander write costs on this machine with nothing held: the
     * slowest of a few, reported beside the held write's cost when the
     * ordering below fails. */
    for (index = 0; index < HOLD_UNHELD_WRITE_SAMPLES; ++index) {
        uint64_t sample;

        started = ovc_monotonic_ns();
        if (!hold_write_with(&fixture, &bystander, other_address, payload,
                             sizeof(payload) - 1, "unheld write")) {
            goto cleanup;
        }
        bystander_written = 1;
        sample = ovc_monotonic_ns() - started;
        if (sample > unheld_write_ns) {
            unheld_write_ns = sample;
        }
    }

    for (index = 0; index < workers; ++index) {
        (void)snprintf(name, sizeof(name), "stuck-%lu.bin",
                       (unsigned long)index);
        if (!hold_paths(&fixture, name, held_addresses[index],
                        sizeof(held_addresses[index]), native,
                        sizeof(native)) ||
            !hold_write(&fixture, held_addresses[index], payload,
                        sizeof(payload) - 1,
                        "write before the permanent hold")) {
            goto cleanup;
        }
        ++prepared_files;
        if (!completion_init(&deletes[index])) {
            goto cleanup;
        }
        ++initialized;
        holds[index] = hold_open(native, 0, HOLD_DENIES_DELETE);
        if (holds[index] == INVALID_HANDLE_VALUE) {
            goto cleanup;
        }
    }
    /* One held delete per worker, each with its caller's cancel token,
     * queued ahead of the bystander write. */
    for (index = 0; index < workers; ++index) {
        delete_cancels[index] = ovstorage_cancel_token_create();
        if (delete_cancels[index] == NULL) {
            goto cleanup;
        }
    }
    started = ovc_monotonic_ns();
    if (ovc_runtime_submit(hold_runtime_probe, &probes[0]) != 0) {
        goto cleanup;
    }
    ++issued_probes;
    if (ovc_runtime_submit_after(started + HOLD_BACKEND_WAIT_NS,
                                 hold_runtime_probe, &probes[1]) != 0) {
        goto cleanup;
    }
    ++issued_probes;
    for (index = 0; index < workers; ++index) {
        completion_prepare(&deletes[index]);
        ovstorage_delete(fixture.layer, held_addresses[index],
                         delete_cancels[index], on_status, &deletes[index]);
        ++issued;
    }
    bystander_started = ovc_monotonic_ns();
    if (!hold_write_with(&fixture, &bystander, other_address, payload,
                         sizeof(payload) - 1, "write beside held deletes")) {
        goto cleanup;
    }
    bystander_elapsed = ovc_monotonic_ns() - bystander_started;
    pending_after_bystander = 0;
    for (index = 0; index < workers; ++index) {
        pending_after_bystander += !completion_is_done(&deletes[index]);
    }
    /* A held delete waits out its hold off its worker: an attempt that
     * meets the hold is queued again for its due time. With one held delete
     * per worker, a wait that slept on its worker, or under the layer
     * mutex, would keep the write from completing until a delete ended, and
     * the uncancelled one ends only at held_name_wait_ms. So the write must
     * complete while every held delete is still pending. Its duration is
     * reported, not judged: a loaded runner stretches it with nothing
     * held. */
    if (pending_after_bystander != (int)workers) {
        fprintf(stderr,
                "a write beside %lu held deletes (one per runtime worker) "
                "took %llu ns, and %d of the deletes had ended before it "
                "completed; an unheld write took %llu ns. Waiting out a hold "
                "must hold neither the layer nor a worker\n",
                (unsigned long)workers,
                (unsigned long long)bystander_elapsed,
                (int)workers - pending_after_bystander,
                (unsigned long long)unheld_write_ns);
        goto cleanup;
    }

    /* The wait ends at the caller's bound: the first delete, never
     * cancelled, reports the hold (PermissionDenied) once the connection's
     * held_name_wait_ms has passed and not before; the others, cancelled
     * at once, report Cancelled well before it. */
    for (index = 1; index < workers; ++index) {
        ovstorage_cancel_token_cancel(delete_cancels[index]);
        completion_wait(&deletes[index]);
        if (deletes[index].status != OvStorage_Status_Cancelled ||
            ovc_monotonic_ns() - started >= HOLD_BACKEND_WAIT_NS) {
            fprintf(stderr,
                    "a held delete its caller cancelled returned status %d "
                    "after %llu ns instead of Cancelled before the %llu ns "
                    "wait\n",
                    (int)deletes[index].status,
                    (unsigned long long)(ovc_monotonic_ns() - started),
                    (unsigned long long)HOLD_BACKEND_WAIT_NS);
            goto cleanup;
        }
    }
    completion_wait(&deletes[0]);
    observer_elapsed = ovc_monotonic_ns() - started;
    elapsed = deletes[0].status_callback_ns - started;
    if (deletes[0].status != OvStorage_Status_PermissionDenied) {
        fprintf(stderr,
                "a delete of a file held past its wait returned status %d "
                "instead of PermissionDenied\n",
                (int)deletes[0].status);
        goto cleanup;
    }
    /* The PermissionDenied names the call that refused, its raw Win32
     * error, and the wait that ran out: the holder refuses delete, so the
     * open for delete answers ERROR_SHARING_VIOLATION. */
    if (strstr(deletes[0].error_message,
               "open for delete: Win32 error 32") == NULL ||
        strstr(deletes[0].error_message, "held_name_wait_ms (2000 ms)") ==
            NULL) {
        fprintf(stderr,
                "the PermissionDenied of a delete held past its wait does "
                "not name its stage, Win32 error and wait: %s\n",
                deletes[0].error_message);
        goto cleanup;
    }
    /* Within one backoff step and a scheduling margin of the configured
     * wait: a limit of the backend's own that ignored the configuration
     * would miss this window. */
    if (!spent_the_deadline(elapsed, HOLD_BACKEND_WAIT_NS,
                            "delete of a file held past its wait") ||
        elapsed >= HOLD_BACKEND_WAIT_NS + HOLD_BACKEND_WAIT_NS / 2u) {
        fprintf(stderr,
                "a delete of a file held past its %llu ns wait reported "
                "after %llu ns\n",
                (unsigned long long)HOLD_BACKEND_WAIT_NS,
                (unsigned long long)elapsed);
        for (index = 0; index < issued_probes; ++index) {
            completion_wait(&probes[index]);
        }
        fprintf(stderr,
                "held-delete timing (ns): initial_probe=%llu "
                "deadline_probe_lag=%llu callback_after_submit=%llu "
                "observer_after_callback=%llu "
                "bystander=%llu unheld_write=%llu workers=%lu\n",
                (unsigned long long)(probes[0].status_callback_ns - started),
                (unsigned long long)(probes[1].status_callback_ns - started -
                                     HOLD_BACKEND_WAIT_NS),
                (unsigned long long)(deletes[0].status_callback_ns - started),
                (unsigned long long)(started + observer_elapsed -
                                     deletes[0].status_callback_ns),
                (unsigned long long)bystander_elapsed,
                (unsigned long long)unheld_write_ns,
                (unsigned long)workers);
        goto cleanup;
    }
    for (index = 0; index < workers; ++index) {
        (void)CloseHandle(holds[index]);
        holds[index] = INVALID_HANDLE_VALUE;
        completion_prepare(&fixture.completion);
        ovstorage_delete(fixture.layer, held_addresses[index], NULL,
                         on_status, &fixture.completion);
        completion_wait(&fixture.completion);
        if (!completion_succeeded("delete once the hold is gone",
                                  &fixture.completion)) {
            goto cleanup;
        }
    }
    issued = 0;
    completion_prepare(&fixture.completion);
    ovstorage_delete(fixture.layer, other_address, NULL, on_status,
                     &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("delete of the bystander",
                              &fixture.completion)) {
        goto cleanup;
    }

    /* A write held at publish, cancelled between attempts: Cancelled, the
     * destination untouched, and its staged sibling removed. */
    if (!hold_paths(&fixture, "cancelled.bin", address, sizeof(address),
                    native, sizeof(native)) ||
        !hold_write(&fixture, address, payload, sizeof(payload) - 1,
                    "write before the cancelled held write")) {
        goto cleanup;
    }
    holds[0] = hold_open(native, 0, HOLD_DENIES_DELETE);
    cancel = ovstorage_cancel_token_create();
    if (holds[0] == INVALID_HANDLE_VALUE || cancel == NULL) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_write(fixture.layer, address, other_payload,
                    sizeof(other_payload) - 1, &write_options, cancel,
                    on_info, &fixture.completion);
    /* The staged sibling appears before the bytes are written and synced;
     * the publish meets the hold after that. Cancelling only once the write
     * has had HOLD_TRANSIENT_NS more, far longer than a write and its sync,
     * makes the cancel land between held attempts, where the staged state is
     * the task's to clean up, rather than on the write's own pre-publish
     * cancel check. */
    while (hold_staging_siblings(&fixture) == 0 &&
           !completion_is_done(&fixture.completion)) {
        ovc_sleep_ns(OVC_WIN32_TRANSIENT_FIRST_BACKOFF_NS);
    }
    ovc_sleep_ns(HOLD_TRANSIENT_NS);
    if (completion_is_done(&fixture.completion)) {
        fprintf(stderr,
                "a write onto a held name completed (status %d) before its "
                "cancel\n",
                (int)fixture.completion.status);
        goto cleanup;
    }
    ovstorage_cancel_token_cancel(cancel);
    completion_wait(&fixture.completion);
    if (fixture.completion.status != OvStorage_Status_Cancelled) {
        fprintf(stderr,
                "a held write cancelled between attempts returned status %d "
                "instead of Cancelled\n",
                (int)fixture.completion.status);
        goto cleanup;
    }
    if (hold_staging_siblings(&fixture) != 0) {
        fprintf(stderr, "a cancelled held write left its staged sibling\n");
        goto cleanup;
    }
    (void)CloseHandle(holds[0]);
    holds[0] = INVALID_HANDLE_VALUE;
    if (!read_equals(fixture.layer, &fixture.completion, address, payload,
                     sizeof(payload) - 1, "read after the cancelled write")) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_delete(fixture.layer, address, NULL, on_status,
                     &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("delete after the cancelled write",
                              &fixture.completion)) {
        goto cleanup;
    }

    /* A read-only file refuses the delete for good; its attributes say so,
     * and the cleanup helper reports EACCES at once. */
    if (!hold_paths(&fixture, "read-only.bin", address, sizeof(address),
                    native, sizeof(native)) ||
        !hold_write(&fixture, address, payload, sizeof(payload) - 1,
                    "write before the read-only unlink") ||
        !hold_set_read_only(native, 1)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    errno = 0;
    if (unlink(native) == 0 || errno != EACCES) {
        fprintf(stderr,
                "unlink of a read-only file returned errno %d (%s) instead of "
                "EACCES\n",
                errno, strerror(errno));
        goto cleanup;
    }
    elapsed = ovc_monotonic_ns() - started;
    if (elapsed >= OVC_TEST_HELD_NAME_WAIT_NS / 2u) {
        fprintf(stderr,
                "unlink of a read-only file took %llu ns; a denial the target "
                "explains is reported without waiting\n",
                (unsigned long long)elapsed);
        goto cleanup;
    }
    if (!hold_set_read_only(native, 0) || unlink(native) != 0) {
        fprintf(stderr, "removing the read-only file failed: %s\n",
                strerror(errno));
        goto cleanup;
    }

    /* Writing onto a directory's name renames onto a directory, which
     * Windows refuses with ERROR_ACCESS_DENIED for good; the destination's
     * attributes say so, and the refusal is not waited out. */
    if (!hold_paths(&fixture, "a-directory/", address, sizeof(address),
                    native, sizeof(native)) ||
        !hold_paths(&fixture, "a-directory", file_address,
                    sizeof(file_address), native, sizeof(native))) {
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_create_directory(fixture.layer, address, NULL, on_info,
                               &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("create_directory before the write onto it",
                              &fixture.completion)) {
        goto cleanup;
    }
    started = ovc_monotonic_ns();
    completion_prepare(&fixture.completion);
    ovstorage_write(fixture.layer, file_address, payload, sizeof(payload) - 1,
                    &write_options, NULL, on_info, &fixture.completion);
    completion_wait(&fixture.completion);
    elapsed = ovc_monotonic_ns() - started;
    if (fixture.completion.status != OvStorage_Status_PermissionDenied) {
        fprintf(stderr,
                "write onto a directory returned status %d instead of "
                "PermissionDenied\n",
                (int)fixture.completion.status);
        goto cleanup;
    }
    if (elapsed >= HOLD_BACKEND_WAIT_NS / 2u) {
        fprintf(stderr,
                "write onto a directory took %llu ns; a denial the "
                "destination explains is reported without waiting\n",
                (unsigned long long)elapsed);
        goto cleanup;
    }
    completion_prepare(&fixture.completion);
    ovstorage_delete_directory(fixture.layer, address, NULL, on_status,
                               &fixture.completion);
    completion_wait(&fixture.completion);
    if (!completion_succeeded("delete_directory of the written-onto "
                              "directory",
                              &fixture.completion)) {
        goto cleanup;
    }
    exit_code = EXIT_SUCCESS;
cleanup:
    if (cancel != NULL) {
        ovstorage_cancel_token_cancel(cancel);
        completion_wait(&fixture.completion);
    }
    for (index = 0; index < issued; ++index) {
        ovstorage_cancel_token_cancel(delete_cancels[index]);
        completion_wait(&deletes[index]);
    }
    for (index = 0; index < HOLD_MAX_WORKERS; ++index) {
        if (holds[index] != INVALID_HANDLE_VALUE) {
            (void)CloseHandle(holds[index]);
        }
        if (delete_cancels[index] != NULL) {
            ovstorage_cancel_token_destroy(delete_cancels[index]);
        }
    }
    if (exit_code != EXIT_SUCCESS) {
        for (index = 0; index < prepared_files; ++index) {
            (void)hold_cleanup_file(&fixture, held_addresses[index]);
        }
        if (bystander_written) {
            (void)hold_cleanup_file(&fixture, other_address);
        }
    }
    for (index = 0; index < issued_probes; ++index) {
        completion_wait(&probes[index]);
    }
    for (index = 0; index < initialized_probes; ++index) {
        completion_destroy(&probes[index]);
    }
    for (index = 0; index < initialized; ++index) {
        completion_destroy(&deletes[index]);
    }
    if (cancel != NULL) {
        ovstorage_cancel_token_destroy(cancel);
    }
    if (bystander_initialized) {
        completion_destroy(&bystander);
    }
    if (!hold_fixture_close(&fixture)) {
        exit_code = EXIT_FAILURE;
    }
    return exit_code;
}
#endif
