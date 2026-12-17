// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// In-process loopback S3-compatible server for smokes that count what reaches
// the backend. It answers three requests against a path-style endpoint:
//
//   - `HEAD /<bucket>/<key>` (HeadObject): 200 with the object's size, ETag,
//     Last-Modified and `x-amz-version-id`, or 404;
//   - `GET /<bucket>/?list-type=2&prefix=...&delimiter=/` (ListObjectsV2): one
//     untruncated page of the objects and common prefixes under the prefix;
//   - `GET /<bucket>/<key>` (GetObject): object headers and bytes, including
//     partial content for a byte range, or 404.
//
// The bucket is versioned as S3 serves one: a HEAD reports the object's
// version id (`versionIdOf`), and a ListObjectsV2 entry, like S3's, carries
// none. A stat answered from a listing therefore lacks the version a HEAD
// reports.
//
// Anything else is answered 501 and counted as `other`, so a test that
// expects only listings sees an unexpected request. Signatures are not
// checked. One accept thread serves one request per connection; good enough
// for a fixture, not a general-purpose server.

#pragma once

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver::test_support
{

class LocalS3Server
{
#if defined(_WIN32)
    using Socket = SOCKET;
    using SocketLength = int;
    static constexpr Socket invalidSocket = INVALID_SOCKET;
    static void releaseSocket(Socket socket) { ::closesocket(socket); }
    static std::string socketError() { return std::to_string(WSAGetLastError()); }
    static constexpr int shutdownBoth = SD_BOTH;
#else
    using Socket = int;
    using SocketLength = socklen_t;
    static constexpr Socket invalidSocket = -1;
    static void releaseSocket(Socket socket) { ::close(socket); }
    static std::string socketError() { return std::strerror(errno); }
    static constexpr int shutdownBoth = SHUT_RDWR;
#endif

public:
    // What the server was asked since the last `resetCounts()`.
    struct Counts
    {
        // ListObjectsV2 requests, and how many named each prefix.
        int list = 0;
        std::map<std::string, int> listByPrefix;
        // HeadObject requests: the backend's stat.
        int head = 0;
        std::map<std::string, int> headByKey;
        // GetObject requests, including ranged reads.
        int get = 0;
        std::map<std::string, int> getByKey;
        // Unrecognized requests.
        int other = 0;
        std::vector<std::string> otherRequestLines;

        int total() const { return list + head + get + other; }
    };

    // `objects` maps a key (no leading slash, `/`-separated; letters, digits
    // and `._-` only, so no XML or URL escaping is needed) to its bytes.
    LocalS3Server(std::string bucket, std::map<std::string, std::string> objects)
        : m_bucket(std::move(bucket)), m_objects(std::move(objects))
    {
#if defined(_WIN32)
        WSADATA data {};
        const int startup = WSAStartup(MAKEWORD(2, 2), &data);
        if (startup != 0)
        {
            m_error = "WSAStartup failed: " + std::to_string(startup);
            return;
        }
        m_winsockStarted = true;
#endif
        m_socket = ::socket(AF_INET, SOCK_STREAM, 0);
        if (m_socket == invalidSocket)
        {
            m_error = std::string("socket failed: ") + socketError();
            return;
        }

        const int enabled = 1;
#if defined(_WIN32)
        constexpr int reuseOption = SO_EXCLUSIVEADDRUSE;
#else
        constexpr int reuseOption = SO_REUSEADDR;
#endif
        if (::setsockopt(m_socket, SOL_SOCKET, reuseOption,
                reinterpret_cast<const char*>(&enabled), sizeof(enabled)) != 0)
        {
            m_error = std::string("socket exclusivity setup failed: ") + socketError();
            closeSocket();
            return;
        }

        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (::bind(m_socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
        {
            m_error = std::string("bind failed: ") + socketError();
            closeSocket();
            return;
        }
        SocketLength length = sizeof(address);
        if (::getsockname(m_socket, reinterpret_cast<sockaddr*>(&address), &length) != 0)
        {
            m_error = std::string("getsockname failed: ") + socketError();
            closeSocket();
            return;
        }
        m_port = ntohs(address.sin_port);
        if (::listen(m_socket, 16) != 0)
        {
            m_error = std::string("listen failed: ") + socketError();
            closeSocket();
            return;
        }

        m_running = true;
        m_thread = std::thread([this]() { serve(); });
    }

    ~LocalS3Server()
    {
        m_running = false;
        closeSocket();
        if (m_thread.joinable())
        {
            m_thread.join();
        }
#if defined(_WIN32)
        if (m_winsockStarted) WSACleanup();
#endif
    }

    LocalS3Server(const LocalS3Server&) = delete;
    LocalS3Server& operator=(const LocalS3Server&) = delete;

    bool ok() const { return m_socket != invalidSocket && m_running; }
    const std::string& error() const { return m_error; }
    const std::string& bucket() const { return m_bucket; }

    // The path-style endpoint a provider connection is configured with.
    std::string endpoint() const { return "http://127.0.0.1:" + std::to_string(m_port); }

    Counts counts() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_counts;
    }

    void resetCounts()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_counts = Counts();
    }

private:
    void closeSocket()
    {
        const Socket fd = m_socket.exchange(invalidSocket);
        if (fd != invalidSocket)
        {
            ::shutdown(fd, shutdownBoth);
            releaseSocket(fd);
        }
    }

    void serve()
    {
        while (m_running)
        {
            sockaddr_in clientAddress {};
            SocketLength clientLength = sizeof(clientAddress);
            const Socket client = ::accept(m_socket, reinterpret_cast<sockaddr*>(&clientAddress), &clientLength);
            if (client == invalidSocket)
            {
#if defined(_WIN32)
                const int error = WSAGetLastError();
                const bool closed = error == WSAENOTSOCK || error == WSAEINVAL;
#else
                const bool closed = errno == EBADF || errno == EINVAL;
#endif
                if (m_running && !closed)
                {
                    continue;
                }
                return;
            }
#if defined(SO_NOSIGPIPE)
            const int noSignal = 1;
            ::setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, sizeof(noSignal));
#endif
            // A client that connects and sends nothing must not stall the
            // accept thread for good.
#if defined(_WIN32)
            const DWORD receiveTimeout = 5000;
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO,
                reinterpret_cast<const char*>(&receiveTimeout), sizeof(receiveTimeout));
#else
            timeval receiveTimeout {};
            receiveTimeout.tv_sec = 5;
            ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &receiveTimeout, sizeof(receiveTimeout));
#endif
            handleClient(client);
            releaseSocket(client);
        }
    }

    // The request head, read to its blank line: the requests the server
    // answers have no body, and answering before the head is read in full
    // could reset the connection under the client.
    static std::string readRequestHead(Socket client)
    {
        std::string request;
        char buffer[4096];
        while (request.find("\r\n\r\n") == std::string::npos && request.size() < 64 * 1024)
        {
            const auto received = ::recv(client, buffer, static_cast<int>(sizeof(buffer)), 0);
            if (received <= 0)
            {
                break;
            }
            request.append(buffer, static_cast<std::size_t>(received));
        }
        return request;
    }

    static int hexValue(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    static std::string percentDecode(std::string_view text)
    {
        std::string decoded;
        decoded.reserve(text.size());
        for (std::size_t i = 0; i < text.size(); ++i)
        {
            if (text[i] == '%' && i + 2 < text.size() && hexValue(text[i + 1]) >= 0 && hexValue(text[i + 2]) >= 0)
            {
                decoded.push_back(static_cast<char>(hexValue(text[i + 1]) * 16 + hexValue(text[i + 2])));
                i += 2;
            }
            else
            {
                decoded.push_back(text[i]);
            }
        }
        return decoded;
    }

    static std::map<std::string, std::string> parseQuery(std::string_view query)
    {
        std::map<std::string, std::string> parameters;
        while (!query.empty())
        {
            const auto end = query.find('&');
            const std::string_view pair = query.substr(0, end);
            const auto equals = pair.find('=');
            parameters[percentDecode(pair.substr(0, equals))] =
                equals == std::string_view::npos ? std::string() : percentDecode(pair.substr(equals + 1));
            query = end == std::string_view::npos ? std::string_view() : query.substr(end + 1);
        }
        return parameters;
    }

    void handleClient(Socket client)
    {
        const std::string request = readRequestHead(client);
        const auto lineEnd = request.find("\r\n");
        if (lineEnd == std::string::npos)
        {
            return;
        }
        const std::string requestLine = request.substr(0, lineEnd);
        const auto methodEnd = requestLine.find(' ');
        const auto targetEnd = requestLine.find(' ', methodEnd == std::string::npos ? 0 : methodEnd + 1);
        if (methodEnd == std::string::npos || targetEnd == std::string::npos)
        {
            respondOther(client, requestLine);
            return;
        }
        const std::string method = requestLine.substr(0, methodEnd);
        const std::string target = requestLine.substr(methodEnd + 1, targetEnd - methodEnd - 1);
        const auto queryStart = target.find('?');
        const std::string path = percentDecode(target.substr(0, queryStart));
        const auto query = parseQuery(
            queryStart == std::string::npos ? std::string_view() : std::string_view(target).substr(queryStart + 1));

        const std::string bucketPath = "/" + m_bucket;
        const auto listType = query.find("list-type");
        if (method == "GET" && (path == bucketPath || path == bucketPath + "/")
            && listType != query.end() && listType->second == "2")
        {
            const auto prefix = query.find("prefix");
            const auto delimiter = query.find("delimiter");
            respondList(client, prefix == query.end() ? std::string() : prefix->second,
                delimiter == query.end() ? std::string() : delimiter->second);
            return;
        }
        const std::string keyPrefix = bucketPath + "/";
        // The SDK can add SigV4 parameters and its operation name to a read.
        // A GET for an object subresource (e.g. ?attributes) is a separate request.
        const bool isGetObject = method == "GET" && std::all_of(query.begin(), query.end(), [](const auto& parameter) {
            const auto& [name, value] = parameter;
            return name.compare(0, 6, "X-Amz-") == 0 || name.compare(0, 6, "x-amz-") == 0
                || name == "versionId" || (name == "x-id" && value == "GetObject");
        });
        if ((method == "HEAD" || isGetObject)
            && path.size() > keyPrefix.size() && path.compare(0, keyPrefix.size(), keyPrefix) == 0)
        {
            respondObject(client, path.substr(keyPrefix.size()), isGetObject, request);
            return;
        }
        respondOther(client, requestLine);
    }

    void respondList(Socket client, const std::string& prefix, const std::string& delimiter)
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            ++m_counts.list;
            ++m_counts.listByPrefix[prefix];
        }
        std::string contents;
        std::set<std::string> commonPrefixes;
        int keyCount = 0;
        for (const auto& [key, bytes] : m_objects)
        {
            if (key.compare(0, prefix.size(), prefix) != 0)
            {
                continue;
            }
            const auto nested = delimiter.empty() ? std::string::npos : key.find(delimiter, prefix.size());
            if (nested != std::string::npos)
            {
                commonPrefixes.insert(key.substr(0, nested + delimiter.size()));
                continue;
            }
            ++keyCount;
            contents += "<Contents><Key>" + key + "</Key><LastModified>" + std::string(kLastModifiedIso)
                + "</LastModified><ETag>&quot;" + etagOf(key) + "&quot;</ETag><Size>" + std::to_string(bytes.size())
                + "</Size><StorageClass>STANDARD</StorageClass></Contents>";
        }
        std::string body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                           "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>"
            + m_bucket + "</Name><Prefix>" + prefix + "</Prefix>";
        if (!delimiter.empty())
        {
            body += "<Delimiter>" + delimiter + "</Delimiter>";
        }
        body += "<KeyCount>" + std::to_string(keyCount + static_cast<int>(commonPrefixes.size()))
            + "</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>" + contents;
        for (const auto& commonPrefix : commonPrefixes)
        {
            body += "<CommonPrefixes><Prefix>" + commonPrefix + "</Prefix></CommonPrefixes>";
        }
        body += "</ListBucketResult>";
        writeAll(client,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nx-amz-request-id: LOCALS3\r\n"
            "Content-Type: application/xml\r\nContent-Length: "
                + std::to_string(body.size()) + "\r\n\r\n" + body);
    }

    static std::optional<std::string> rangeHeader(std::string_view request)
    {
        // Header names and byte units are case-insensitive.
        std::string headers(request.substr(request.find("\r\n")));
        std::transform(headers.begin(), headers.end(), headers.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        constexpr std::string_view name = "\r\nrange:";
        const auto header = headers.find(name);
        if (header == std::string::npos)
        {
            return std::nullopt;
        }
        const auto value = header + name.size();
        const auto line = headers.substr(value, headers.find("\r\n", value) - value);
        const auto start = line.find_first_not_of(" \t");
        return start == std::string::npos ? std::string() : line.substr(start, line.find_last_not_of(" \t") - start + 1);
    }

    // Translate the follower's bytes=a-b (or bytes=a-) into an object slice.
    static bool parseRange(std::string_view range, std::size_t size, std::size_t& first, std::size_t& last)
    {
        constexpr std::string_view unit = "bytes=";
        if (range.substr(0, unit.size()) != unit || size == 0)
        {
            return false;
        }
        const char* end = range.data() + range.size();
        const auto start = std::from_chars(range.data() + unit.size(), end, first);
        if (start.ec != std::errc{} || start.ptr == end || *start.ptr != '-' || first >= size)
        {
            return false;
        }
        last = size - 1;
        if (start.ptr + 1 != end)
        {
            const auto stop = std::from_chars(start.ptr + 1, end, last);
            if (stop.ec != std::errc{} || stop.ptr != end || last < first)
            {
                return false;
            }
            last = std::min(last, size - 1);
        }
        return true;
    }

    void respondObject(Socket client, const std::string& key, bool isGet, const std::string& request)
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (isGet)
            {
                ++m_counts.get;
                ++m_counts.getByKey[key];
            }
            else
            {
                ++m_counts.head;
                ++m_counts.headByKey[key];
            }
        }
        const auto object = m_objects.find(key);
        if (object == m_objects.end())
        {
            writeAll(client,
                "HTTP/1.1 404 Not Found\r\nConnection: close\r\nx-amz-request-id: LOCALS3\r\n"
                "Content-Length: 0\r\n\r\n");
            return;
        }
        const std::string_view bytes = object->second;
        std::size_t first = 0;
        std::size_t length = bytes.size();
        std::string status = "200 OK";
        std::string contentRange;
        if (const auto range = isGet ? rangeHeader(request) : std::nullopt)
        {
            std::size_t last = 0;
            if (!parseRange(*range, bytes.size(), first, last))
            {
                writeAll(client, "HTTP/1.1 416 Range Not Satisfiable\r\nConnection: close\r\nContent-Range: bytes */"
                    + std::to_string(bytes.size()) + "\r\nContent-Length: 0\r\n\r\n");
                return;
            }
            status = "206 Partial Content";
            length = last - first + 1;
            contentRange = "Content-Range: bytes " + std::to_string(first) + "-" + std::to_string(last)
                + "/" + std::to_string(bytes.size()) + "\r\n";
        }
        writeAll(client,
            "HTTP/1.1 " + status + "\r\n" + contentRange
                + "Connection: close\r\nx-amz-request-id: LOCALS3\r\nETag: \"" + etagOf(key)
                + "\"\r\nLast-Modified: " + std::string(kLastModifiedHttp)
                + "\r\nx-amz-version-id: " + versionIdOf(key)
                + "\r\nContent-Type: application/octet-stream\r\nContent-Length: "
                + std::to_string(length) + "\r\n\r\n");
        if (isGet)
        {
            writeAll(client, bytes.substr(first, length));
        }
    }

    void respondOther(Socket client, const std::string& requestLine)
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            ++m_counts.other;
            m_counts.otherRequestLines.push_back(requestLine);
        }
        writeAll(client,
            "HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nx-amz-request-id: LOCALS3\r\n"
            "Content-Length: 0\r\n\r\n");
    }

public:
    // The version id a HEAD of `key` reports; no listing carries it.
    static std::string versionIdOf(const std::string& key) { return "v1-" + etagOf(key); }

    // One stable validator per key: the same value in a listing and a HEAD.
    static std::string etagOf(const std::string& key)
    {
        std::uint64_t hash = 1469598103934665603ull;
        for (const unsigned char c : key)
        {
            hash = (hash ^ c) * 1099511628211ull;
        }
        static constexpr char digits[] = "0123456789abcdef";
        std::string etag(16, '0');
        for (int i = 15; i >= 0; --i)
        {
            etag[static_cast<std::size_t>(i)] = digits[hash & 0xF];
            hash >>= 4;
        }
        return etag;
    }

private:
    static void writeAll(Socket client, std::string_view data)
    {
        std::size_t sent = 0;
        while (sent < data.size())
        {
            const auto remaining = std::min<std::size_t>(data.size() - sent, 1024 * 1024);
#if defined(MSG_NOSIGNAL)
            constexpr int flags = MSG_NOSIGNAL;
#else
            constexpr int flags = 0;
#endif
            const auto written = ::send(client, data.data() + sent, static_cast<int>(remaining), flags);
            if (written <= 0)
            {
                return;
            }
            sent += static_cast<std::size_t>(written);
        }
    }

    // One modification time for every object, in the two spellings S3 uses.
    static constexpr std::string_view kLastModifiedIso = "2026-01-02T03:04:05.000Z";
    static constexpr std::string_view kLastModifiedHttp = "Fri, 02 Jan 2026 03:04:05 GMT";

    std::string m_bucket;
    std::map<std::string, std::string> m_objects;
    std::string m_error;
    std::atomic<Socket> m_socket { invalidSocket };
#if defined(_WIN32)
    bool m_winsockStarted = false;
#endif
    std::atomic<bool> m_running { false };
    mutable std::mutex m_mutex;
    Counts m_counts;
    std::uint16_t m_port = 0;
    std::thread m_thread;
};

} // namespace ovstorage::usd_resolver::test_support
