// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "../support/platform.hpp"
#include "../../src/write_access_parent.hpp"
#include "support/host_stack_builder.hpp"
#include "support/pending_sign_in_layer.hpp"
#include "support/stat_recording_layer.hpp"
#include "support/unsupported_materialize_layer.hpp"

#include "ovstorage_cxx17.hpp"
#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <iterator>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace
{

using namespace ovstorage::usd_resolver;

int failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

void writeText(const std::filesystem::path& path, const std::string& text)
{
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << text;
    output.close();
    require(static_cast<bool>(output), "write fixture: " + path.string());
}

std::string readText(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>() };
}

void checkPendingSignIn(const std::filesystem::path& root, const std::string& address)
{
    using namespace std::chrono_literals;
    std::string message;
    auto registry = test_support::createHostRegistry(message);
    auto files = test_support::buildHostFileStack(registry, root, message);
    require(files && files.stat(address).ok(), "wrapped file stack serves the existing fixture: " + message);
    if (!files)
    {
        return;
    }
    // Fail before a blocking get (or async future destructor) if the fixture loses a completion.
    const auto completedStatus = [](std::future<ovstorage_status_t>& call) {
        if (call.wait_for(5s) != std::future_status::ready)
        {
            std::cerr << "FAIL: pending-sign-in operation did not complete within five seconds\n";
            std::abort();
        }
        return call.get();
    };
    {
        test_support::PendingSignInProbe probe;
        auto wrapped = test_support::wrapBehindPendingSignIn(files, probe, message);
        require(wrapped.valid(), "pending-sign-in stack builds: " + message);
        if (!wrapped)
        {
            return;
        }
        ovstorage_cxx17::CancelToken token;
        auto stat = std::async(std::launch::async, [&] { return wrapped.stat(address, {}, &token).status().code; });
        auto materialize = std::async(std::launch::async, [&] {
            return wrapped.read_local_file(address, {}, &token).status().code;
        });
        require(probe.waitForHeld(1, 1, 5s), "stat and materialize are held together");
        require(stat.wait_for(50ms) == std::future_status::timeout, "stat stays held before cancellation");
        require(materialize.wait_for(50ms) == std::future_status::timeout, "materialize stays held before cancellation");
        token.cancel();
        require(completedStatus(stat) == OVSTORAGE_STATUS_CANCELLED, "the token ends stat as Cancelled");
        require(completedStatus(materialize) == OVSTORAGE_STATUS_CANCELLED, "the token ends materialize as Cancelled");
        require(probe.cancelled == 2 && probe.expired == 0 && probe.served == 0,
            "both holds ended by token without expiring or reading the file");
    }
    {
        test_support::PendingSignInProbe probe(50ms);
        auto wrapped = test_support::wrapBehindPendingSignIn(files, probe, message);
        require(wrapped.valid(), "expiry fixture builds: " + message);
        if (!wrapped)
        {
            return;
        }
        auto stat = std::async(std::launch::async, [&] { return wrapped.stat(address).status().code; });
        const auto status = completedStatus(stat);
        require(status != OVSTORAGE_STATUS_OK && status != OVSTORAGE_STATUS_CANCELLED,
            "a hold without a token returns the unrouted failure at expiry");
        require(probe.heldStats == 1 && probe.expired == 1 && probe.cancelled == 0 && probe.served == 0,
            "the tokenless hold expired without serving the file");
    }
}

void checkCloseCancelsHeldOperations(const std::filesystem::path& root)
{
    using namespace std::chrono_literals;
    std::string message;
    auto registry = test_support::createHostRegistry(message);
    auto files = test_support::buildHostFileStack(registry, root, message);
    require(files.valid(), "file stack for close builds: " + message);
    if (!files)
    {
        return;
    }
    const auto writeLayer = [&](const char* name) {
        const auto path = root / name;
        writeText(path, "#usda 1.0\n");
        const auto url = test_support::fileUrl(path);
        require(files.stat(url).ok(), "file stack can stat " + url + " before wrapping");
        return url;
    };
    const auto statUrl = writeLayer("stat.usda");
    const auto existenceUrl = writeLayer("existence.usda");
    const auto assetUrl = writeLayer("materialize.usda");

    test_support::PendingSignInProbe probe;
    auto wrapped = test_support::wrapBehindPendingSignIn(files, probe, message);
    require(wrapped.valid(), "pending-sign-in layer for close builds: " + message);
    if (!wrapped)
    {
        return;
    }
    std::mutex traceMutex;
    std::vector<ResolverTraceEvent> events;
    OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.layerHandle = std::move(wrapped);
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = ovStorageBridgeFactory(std::move(bridgeOptions));
    options.resolveVerifiesExistence = true;
    options.resolveExistencePositiveTtl = 1min;
    options.resolveExistenceNegativeTtl = 1min;
    options.traceSink = [&](const ResolverTraceEvent& event) {
        std::lock_guard lock(traceMutex);
        events.push_back(event);
    };
    auto created = createResolverStorage(std::move(options));
    require(created.ok(), "storage for pending-sign-in operations initializes: " + created.status.message);
    if (!created.ok())
    {
        return;
    }
    const auto& storage = created.storage;
    auto stat = std::async(std::launch::async, [&] { return storage->stat(statUrl); });
    auto existence = std::async(std::launch::async, [&] { return storage->resolveExistence(existenceUrl); });
    auto materialize = std::async(std::launch::async, [&] { return storage->materialize(assetUrl); });
    require(probe.waitForHeld(2, 1, 5s), "both stats and the materialize reach the sign-in hold before close");
    auto close = std::async(std::launch::async, [&] { return storage->close(); });
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    const auto completed = [&](auto& call, const char* operation) {
        if (call.wait_until(deadline) != std::future_status::ready)
        {
            std::cerr << "FAIL: " << operation << " did not complete within ten seconds of close\n";
            std::abort();
        }
        return call.get();
    };
    const auto leases = completed(close, "close");
    const auto statResult = completed(stat, "stat");
    const auto existenceResult = completed(existence, "resolveExistence");
    const auto assetResult = completed(materialize, "materialize");
    require(leases == 0, "close reports zero live leases");
    require(statResult.status.code == StorageErrorCode::Cancelled && !statResult.metadata,
        "the held stat returns Cancelled without metadata");
    require(existenceResult.status.code == StorageErrorCode::Cancelled && !existenceResult.metadata,
        "the held existence probe returns Cancelled without metadata");
    require(assetResult.status.code == StorageErrorCode::Cancelled && !assetResult.asset.valid(),
        "the held materialize returns Cancelled without an asset");
    require(probe.cancelled == 3 && probe.served == 0 && probe.expired == 0,
        "the bridge token cancels all three operations without serving or expiring any");

    const auto afterClose = storage->resolveExistence(existenceUrl);
    require(afterClose.status.code == StorageErrorCode::Unavailable && afterClose.status.message == "storage closed",
        "retrying the existence probe after close reports Unavailable with the storage closed reason");
    const auto hasCancelledTrace = [&](const char* operation, const std::string& url) {
        return std::any_of(events.begin(), events.end(), [&](const ResolverTraceEvent& event) {
            return event.operation == operation && event.identifier == url
                && event.status.code == StorageErrorCode::Cancelled;
        });
    };
    require(hasCancelledTrace("stat.end", statUrl), "stat.end records the cancelled stat");
    require(hasCancelledTrace("stat.end", existenceUrl), "stat.end records the cancelled existence probe");
    require(hasCancelledTrace("open_asset.end", assetUrl), "open_asset.end records the cancelled materialize");
    require(std::none_of(events.begin(), events.end(), [](const ResolverTraceEvent& event) {
        return event.operation == "resolve_existence_cache.hit";
    }), "the existence probe and its retry have no cache hit");
}

void checkWriteAccess(StorageBridge& bridge, const std::filesystem::path& root)
{
    const auto path = root / "access.usda";
    const std::string address = test_support::fileUrl(path);
    const std::string payload = "write-access probes must not change these bytes";
    writeText(path, payload);
    require(bridge.canWriteRoute(address), "permission fixture route advertises writes");
    require(bridge.checkWriteAccess(address).outcome == StorageWriteAccessOutcome::Allowed,
        "existing writable file allows write access (including a null backend reason)");

    const auto originalPermissions = std::filesystem::status(path).permissions();
    std::filesystem::permissions(path,
        std::filesystem::perms::owner_read | std::filesystem::perms::group_read
            | std::filesystem::perms::others_read);
    const auto denied = bridge.checkWriteAccess(address);
    require(denied.outcome == StorageWriteAccessOutcome::Denied && denied.status.ok(),
        "read-only file denies access without an operation error");
    require(denied.address == address, "denial names the probed file address");
    const std::string reason = "filesystem metadata denies at least one requested operation";
    require(denied.reason == reason, "denial retains the backend-owned reason after callback cleanup");
    std::filesystem::permissions(path, originalPermissions);
    require(bridge.checkWriteAccess(address).outcome == StorageWriteAccessOutcome::Allowed,
        "permission updates are observed without a cached denial");
    require(readText(path) == payload, "access probes preserve the existing file's bytes");

    const std::string rootAddress = test_support::fileRootUrl(root);
    require(bridge.checkWriteAccess(rootAddress + "missing/child.usda").outcome
            == StorageWriteAccessOutcome::Allowed,
        "missing objects walk to the writable routed root");
    std::string deepest = rootAddress;
    for (int i = 0; i < 7; ++i)
    {
        deepest += "missing/";
    }
    require(bridge.checkWriteAccess(deepest + "child.usda").outcome == StorageWriteAccessOutcome::Allowed,
        "the eighth parent probe can reach the writable routed root");
    require(bridge.checkWriteAccess(deepest + "missing/child.usda").outcome
            == StorageWriteAccessOutcome::Unreported,
        "a ninth parent is outside the probe budget");
    require(!std::filesystem::exists(root / "missing"), "parent probing never creates directories");

    const auto unrouted = bridge.checkWriteAccess(test_support::fileUrl(root.parent_path() / "outside.usda"));
    require(unrouted.outcome == StorageWriteAccessOutcome::Error && !unrouted.status.ok(),
        "route lookup failure stays an error, not an access denial");

#if !defined(_WIN32)
    // Windows directory read-only attributes do not express POSIX write bits.
    const auto directory = root / "read-only";
    std::filesystem::create_directory(directory);
    const auto directoryPermissions = std::filesystem::status(directory).permissions();
    std::filesystem::permissions(directory,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec
            | std::filesystem::perms::group_read | std::filesystem::perms::group_exec
            | std::filesystem::perms::others_read | std::filesystem::perms::others_exec);
    const std::string directoryAddress = test_support::fileRootUrl(directory);
    for (const auto* suffix : { "child.usda", "missing/child.usda", "missing/" })
    {
        const auto parentDenied = bridge.checkWriteAccess(directoryAddress + suffix);
        require(parentDenied.outcome == StorageWriteAccessOutcome::Denied,
            "missing target stops at its nearest existing read-only parent");
        require(parentDenied.address == directoryAddress && parentDenied.reason == reason,
            "parent denial names the prefix and preserves the backend reason");
    }
    // Routing accepts these spellings of the same file root. Its reported root
    // is canonical, while the requested address and denial keep their spelling.
    std::string encodedRoot = rootAddress;
    const auto component = encodedRoot.rfind('/', encodedRoot.size() - 2) + 1;
    require(encodedRoot[component] == 'o', "fixture root starts with an unreserved o");
    encodedRoot.replace(component, 1, "%6f");
    for (const auto& equivalent : { encodedRoot + "read-only/",
             std::string("FILE:") + directoryAddress.substr(5),
             std::string("file://localhost") + directoryAddress.substr(7) })
    {
        const auto parentDenied = bridge.checkWriteAccess(equivalent + "missing/child.usda");
        require(parentDenied.outcome == StorageWriteAccessOutcome::Denied,
            "equivalent routed spelling reaches the read-only parent: " + equivalent);
        require(parentDenied.address == equivalent && parentDenied.reason == reason,
            "equivalent spelling preserves the denying prefix and backend reason");
    }
    std::filesystem::permissions(directory, directoryPermissions);
    require(bridge.checkWriteAccess(directoryAddress + "child.usda").outcome
            == StorageWriteAccessOutcome::Allowed,
        "parent permission changes are observed on the next probe chain");
    require(std::filesystem::is_empty(directory), "parent permission checks never write a child");
#endif
}

} // namespace

int main()
{
    // The file provider rejects query/fragment suffixes, so test the actual
    // bridge parent parser directly for URI component boundaries.
    for (const auto* suffix : { "?token=a/b/c/d/e/f/g/h/i/j",
             "#fragment/a/b/c/d/e/f/g/h/i/j", "?token=a/b#fragment/c/d" })
    {
        const auto parent = detail::parentWriteAccessPrefix(
            std::string("s3://bucket/readonly/new.usda") + suffix);
        require(parent == std::optional<std::string>("s3://bucket/readonly/"),
            "suffix slashes do not consume parent levels");
        require(detail::parentWriteAccessPrefix(std::string("s3://bucket/readonly/") + suffix)
                == std::optional<std::string>("s3://bucket/"),
            "directory parents use the path's trailing slash, not the suffix");
        require(!detail::parentWriteAccessPrefix(std::string("s3://bucket") + suffix),
            "suffix slashes cannot supply a missing URI path");
        require(!detail::parentWriteAccessPrefix(std::string("s3://bucket/") + suffix),
            "URI authority roots have no parent");
    }
    // metadataFromInfo relies on the wrapper preserving the native presence flag.
    {
        ovstorage_info_t info{};
        info.mtime_unix_nanos = 42;
        const ovstorage_cxx17::InfoView view(&info);
        require(!view.mtime_unix_nanos().has_value(),
            "unset mtime stays absent even when the native value is nonzero");
        info.has_mtime_unix_nanos = true;
        info.mtime_unix_nanos = 0;
        require(view.mtime_unix_nanos() == 0,
            "present epoch-zero mtime is distinct from absent metadata");
        info.mtime_unix_nanos = 42;
        require(view.mtime_unix_nanos() == 42, "present mtime preserves its nanosecond value");
    }

    const auto root = std::filesystem::temp_directory_path()
        / ("ovstorage-usd-resolver-bridge-contract-smoke-"
            + std::to_string(test_support::processId()));
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);

    const std::string payload = "#usda 1.0\n# bridge contract smoke\n";
    const auto payloadPath = root / "root.usda";
    writeText(payloadPath, payload);
    const std::string address = test_support::fileUrl(payloadPath);
    checkPendingSignIn(root, address);
    checkCloseCancelsHeldOperations(root);

    const auto configPath = root / "fixture.toml";
    const std::string absoluteRoot = std::filesystem::absolute(root).generic_string();
    writeText(configPath,
        "[ovstorage]\n"
        "root = \"file\"\n\n"
        "[ovstorage.layers.file]\n\n"
        "[[ovstorage.connections]]\n"
        "backend_kind = \"file\"\n"
        "config = { root = \"" + absoluteRoot + "\" }\n");

    // Check the configuration fixture independently of the negative cases.
    {
        OvStorageBridgeOptions options;
        options.configPath = configPath;
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok(), "valid TOML initializes the bridge: " + status.message);
    }
    {
        OvStorageBridgeOptions options;
        options.configPath = root / "missing.toml";
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(!status.ok(), "missing TOML fails initialization");
        require(status.code != StorageErrorCode::NotFound,
            "missing TOML is a setup failure, never object NotFound");
    }
    {
        OvStorageBridgeOptions options;
        options.configPath = configPath;
        options.pluginDirectory = root / "not-a-dir";
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.code == StorageErrorCode::InvalidArgument,
            "nonexistent plugin directory reports InvalidArgument: " + status.message);
    }
    {
        const auto plugins = root / "readme-only";
        std::filesystem::create_directories(plugins);
        writeText(plugins / "README.txt", "No native providers here.\n");
        OvStorageBridgeOptions options;
        options.configPath = configPath;
        options.pluginDirectory = plugins;
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.code == StorageErrorCode::InvalidArgument,
            "README-only plugin directory reports InvalidArgument");
        require(status.message.find("contains no native provider libraries") != std::string::npos,
            "README-only plugin directory explains the missing native libraries");
    }
    {
        const auto plugins = root / "bogus-plugins";
        const auto alpha = plugins / test_support::providerLibraryName("alpha");
        const auto beta = plugins / test_support::providerLibraryName("beta");
        const auto zeta = plugins / test_support::providerLibraryName("zeta");
        std::filesystem::create_directories(beta);

        // A provider-shaped directory alone must not be treated as a library.
        OvStorageBridgeOptions directoryOptions;
        directoryOptions.configPath = configPath;
        directoryOptions.pluginDirectory = plugins;
        StorageStatus directoryStatus;
        auto directoryBridge = createOvStorageBridge(std::move(directoryOptions), directoryStatus);
        require(directoryStatus.code == StorageErrorCode::InvalidArgument
                && directoryStatus.message.find("contains no native provider libraries") != std::string::npos,
            "provider-shaped subdirectories are excluded from library discovery");

        // Create zeta first so insertion order differs from lexical order.
        writeText(zeta, "not a native library\n");
        writeText(alpha, "not a native library\n");
        OvStorageBridgeOptions options;
        options.configPath = configPath;
        options.pluginDirectory = plugins;
        StorageStatus status;
#if defined(_WIN32)
        const DWORD processErrorMode = GetErrorMode();
        const DWORD originalThreadErrorMode = GetThreadErrorMode();
#endif
        {
#if defined(_WIN32)
            // This fixture deliberately loads malformed DLLs. Prevent Windows
            // from opening a modal loader dialog during an unattended test.
            DWORD previousErrorMode = 0;
            const bool modeSet = SetThreadErrorMode(
                originalThreadErrorMode | SEM_FAILCRITICALERRORS, &previousErrorMode) != 0;
            require(modeSet, "suppress loader dialogs for the invalid DLL fixture");
            if (!modeSet)
            {
                return EXIT_FAILURE;
            }
            struct RestoreThreadErrorMode
            {
                DWORD mode;
                ~RestoreThreadErrorMode()
                {
                    require(SetThreadErrorMode(mode, nullptr) != 0,
                        "restore the original test thread error mode");
                }
            } restoreErrorMode{ previousErrorMode };
#endif
            auto bridge = createOvStorageBridge(std::move(options), status);
        }
#if defined(_WIN32)
        require(GetThreadErrorMode() == originalThreadErrorMode,
            "invalid DLL fixture restores the caller thread error mode");
        require(GetErrorMode() == processErrorMode,
            "invalid DLL fixture leaves the process error mode unchanged");
#endif
        require(!status.ok(), "bogus provider library fails initialization");
        require(status.code != StorageErrorCode::NotFound,
            "bogus provider library is a setup failure, never object NotFound");
        require(status.message.find(alpha.string()) != std::string::npos,
            "sorted provider loading reports the alpha path first: " + status.message);
        require(status.message.find(zeta.string()) == std::string::npos,
            "sorted provider loading stops before the zeta path");
        require(status.message.find(beta.string()) == std::string::npos,
            "provider loading does not report the beta subdirectory as a library");
    }
    {
        OvStorageBridgeOptions options;
        options.configPath = configPath;
        options.loadDefaultConfig = true;
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.code == StorageErrorCode::InvalidArgument,
            "explicit and default configuration together report InvalidArgument");
        require(status.message.find("mutually exclusive") != std::string::npos,
            "conflicting configuration choices explain mutual exclusion");
    }
    {
        OvStorageBridgeOptions options;
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.code == StorageErrorCode::InvalidArgument,
            "neither host handle nor configuration reports InvalidArgument");
    }
    {
        OvStorageBridgeOptions options;
        options.layerHandle.emplace();
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.code == StorageErrorCode::InvalidArgument,
            "engaged-null handle reports InvalidArgument at initialization");
        require(static_cast<bool>(bridge), "engaged-null construction still returns a bridge");
        if (bridge)
        {
            const auto caps = bridge->capabilities();
            require(!caps.canStat && !caps.canRead && !caps.canReadRange
                    && !caps.canMaterialize && !caps.canWrite
                    && !caps.canWriteNoOverwrite && !caps.canWriteIfMatch,
                "engaged-null bridge advertises no capabilities");
            const auto access = bridge->checkWriteAccess(address);
            require(access.outcome == StorageWriteAccessOutcome::Error
                    && access.status.code == StorageErrorCode::InvalidArgument,
                "write access preserves bridge initialization failure");
        }
    }
    {
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), "file stack registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, root, message);
        require(message.empty(), "file stack builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(handle);
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok(), "file stack bridge initializes: " + status.message);
        require(static_cast<bool>(bridge), "file stack construction returns a bridge");
        if (bridge)
        {
            checkWriteAccess(*bridge, root);
            const auto empty = bridge->read(StorageReadRequest::range(address, 0, 0));
            require(empty.status.code == StorageErrorCode::InvalidArgument,
                "zero-length range reports InvalidArgument");
            require(empty.status.message.find("non-zero length") != std::string::npos,
                "zero-length range explains the non-zero length requirement");
            const auto overflow = bridge->read(StorageReadRequest::range(address, UINT64_MAX, 2));
            require(overflow.status.code == StorageErrorCode::InvalidArgument,
                "overflowing range reports InvalidArgument");
            require(overflow.status.message.find("overflows uint64") != std::string::npos,
                "overflowing range explains uint64 overflow");
            const auto range = bridge->read(StorageReadRequest::range(address, 1, 4));
            require(range.status.ok(), "valid range read succeeds: " + range.status.message);
            require(std::string(range.bytes.begin(), range.bytes.end()) == payload.substr(1, 4),
                "valid range read returns exactly the requested bytes");

            StorageWriteRequest request;
            request.identifier = test_support::fileRootUrl(root) + "created.usda";
            request.bytes.assign(payload.begin(), payload.end());
            request.precondition = StorageWritePrecondition::matchEtag("");
            const auto emptyEtag = bridge->write(request);
            require(emptyEtag.status.code == StorageErrorCode::InvalidArgument,
                "empty MatchEtag reports InvalidArgument");
            require(emptyEtag.status.message.find("non-empty etag") != std::string::npos,
                "empty MatchEtag explains the non-empty etag requirement");
            request.precondition = StorageWritePrecondition::fail();
            const auto created = bridge->write(request);
            require(created.status.ok(), "create-only write to a fresh identifier succeeds: " + created.status.message);
            require(readText(root / "created.usda") == payload,
                "create-only write stores the requested bytes");

            // A fresh empty vector may supply a null data pointer to the wrapper.
            StorageWriteRequest emptyRequest;
            emptyRequest.identifier = test_support::fileUrl(root / "empty.usda");
            emptyRequest.precondition = StorageWritePrecondition::fail();
            const auto emptyCreated = bridge->write(emptyRequest);
            require(emptyCreated.status.ok(), "empty create-only write succeeds: " + emptyCreated.status.message);
            require(emptyCreated.metadata && emptyCreated.metadata->size == 0,
                "empty write reports a present zero size");
            require(std::filesystem::exists(root / "empty.usda")
                    && std::filesystem::file_size(root / "empty.usda") == 0,
                "empty write creates a zero-byte file");
            const auto emptyRead = bridge->read(StorageReadRequest::all(emptyRequest.identifier));
            require(emptyRead.status.ok(), "empty written file reads successfully: " + emptyRead.status.message);
            require(emptyRead.bytes.empty(), "empty written file returns no bytes");

            emptyRequest.identifier = request.identifier;
            emptyRequest.precondition = StorageWritePrecondition::overwrite();
            const auto emptyOverwrite = bridge->write(emptyRequest);
            require(emptyOverwrite.status.ok(), "empty overwrite succeeds: " + emptyOverwrite.status.message);
            require(std::filesystem::exists(root / "created.usda")
                    && std::filesystem::file_size(root / "created.usda") == 0,
                "empty overwrite truncates existing bytes");

            const auto absent = bridge->materialize(test_support::fileUrl(root / "absent.usda"));
            require(absent.status.code == StorageErrorCode::NotFound,
                "plain file materialize preserves NotFound for a missing object");
        }
    }
    {
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), "single-shot registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, root, message);
        require(message.empty(), "single-shot file stack builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(handle);
        auto factory = ovStorageBridgeFactory(std::move(options));
        auto first = factory();
        require(static_cast<bool>(first), "single-shot factory first call returns a bridge");
        if (first)
        {
            const auto stat = first->stat(address);
            require(stat.status.ok(), "single-shot factory first stat succeeds: " + stat.status.message);
        }
        auto second = factory();
        require(static_cast<bool>(second), "single-shot factory second call returns a bridge");
        if (second)
        {
            const auto stat = second->stat(address);
            require(stat.status.code == StorageErrorCode::Unavailable,
                "single-shot factory second stat reports Unavailable");
            require(stat.status.message.find("invoked more than once") != std::string::npos,
                "single-shot factory second stat explains repeated invocation");
        }
    }
    {
        test_support::WriteAccessDecisionProbe probe;
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), "access-decision registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, root, message);
        require(message.empty(), "access-decision file stack builds: " + message);
        auto wrapped = test_support::wrapWithoutLocalMaterialization(handle, message, nullptr, &probe);
        require(message.empty(), "access-decision wrapper builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(wrapped);
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok() && bridge, "access-decision bridge initializes: " + status.message);
        if (bridge)
        {
            const auto path = root / "access-decision.usda";
            const auto target = test_support::fileUrl(path);
            writeText(path, payload);
            const auto originalPermissions = std::filesystem::status(path).permissions();
            const auto checkDenied = [&](const std::string& label, const std::string& reason, bool reasonPresent) {
                probe.checkAccessCalls = 0;
                probe.reasonPresent = !reasonPresent;
                const auto access = bridge->checkWriteAccess(target);
                require(access.outcome == StorageWriteAccessOutcome::Denied && access.status.ok(),
                    label + " rejects allowed=false even when denied_ops.write is false");
                require(access.address == target && access.reason == reason,
                    label + " preserves the denying address and supplies the expected reason");
                require(probe.reasonPresent == reasonPresent,
                    label + " exercises the intended native reason presence");
                require(probe.checkAccessCalls == 1,
                    label + " stops at the denial without probing parents");
            };

            const std::string fallback = "backend denied write access for this address";
            std::filesystem::permissions(path, originalPermissions | std::filesystem::perms::owner_write);
            checkDenied("absent reason", fallback, false);
            std::filesystem::permissions(path,
                std::filesystem::perms::owner_read | std::filesystem::perms::group_read
                    | std::filesystem::perms::others_read);
            checkDenied("backend reason", "filesystem metadata denies at least one requested operation", true);
            std::filesystem::permissions(path, originalPermissions);
            require(readText(path) == payload, "access-decision probes preserve the existing bytes");
        }
    }
    for (const auto code : { OvStoragePlugin_ErrorCode_NotFound, OvStoragePlugin_ErrorCode_PermissionDenied })
    {
        const bool notFound = code == OvStoragePlugin_ErrorCode_NotFound;
        const std::string name = notFound ? "NotFound" : "PermissionDenied";
        const auto expected = notFound ? StorageErrorCode::NotFound : StorageErrorCode::PermissionDenied;
        test_support::MaterializeErrorProbe probe{ code };
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), name + " registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, root, message);
        require(message.empty(), name + " file stack builds: " + message);
        auto wrapped = test_support::wrapWithoutLocalMaterialization(handle, message, &probe);
        require(message.empty(), name + " materialize-error wrapper builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(wrapped);
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok(), name + " bridge initializes: " + status.message);
        require(static_cast<bool>(bridge), name + " construction returns a bridge");
        if (bridge)
        {
            // An erroneous fallback would succeed for this address, unlike the
            // plain missing-file case where both operations return NotFound.
            const auto read = bridge->read(StorageReadRequest::all(address));
            require(read.status.ok(), name + " wrapped whole-object read succeeds: " + read.status.message);
            require(std::string(read.bytes.begin(), read.bytes.end()) == payload,
                name + " wrapped whole-object read preserves passthrough bytes");
            require(probe.readCalls == 1, name + " fixture observes the direct read");
            probe.readCalls = 0;

            const auto materialized = bridge->materialize(address);
            require(materialized.status.code == expected,
                name + " local materialization preserves the error: " + materialized.status.message);
            require(probe.materializeCalls == 1, name + " local materialization is attempted exactly once");
            require(probe.readCalls == 0, name + " local materialization never falls back to read");
            require(materialized.localPath.empty() && !materialized.lease,
                name + " local materialization returns no path or lease");
        }
    }
    {
        test_support::MaterializeErrorProbe probe{ OvStoragePlugin_ErrorCode_Unsupported };
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), "fallback registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, root, message);
        require(message.empty(), "fallback file stack builds: " + message);
        auto wrapped = test_support::wrapWithoutLocalMaterialization(handle, message, &probe);
        require(message.empty(), "unsupported-materialize wrapper builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(wrapped);
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok(), "fallback bridge initializes: " + status.message);
        require(static_cast<bool>(bridge), "fallback construction returns a bridge");
        if (bridge)
        {
            const auto read = bridge->read(StorageReadRequest::all(address));
            require(read.status.ok(), "wrapped whole-object read succeeds: " + read.status.message);
            require(std::string(read.bytes.begin(), read.bytes.end()) == payload,
                "wrapped whole-object read preserves passthrough bytes");
            require(probe.readCalls == 1, "Unsupported fixture observes the direct read");
            probe.readCalls = 0;

            auto materialized = bridge->materialize(address);
            require(materialized.status.ok(),
                "Unsupported local materialization falls back successfully: " + materialized.status.message);
            require(probe.materializeCalls == 1, "Unsupported local materialization is attempted exactly once");
            require(probe.readCalls == 1, "Unsupported local materialization falls back to one read");
            require(static_cast<bool>(materialized.lease), "fallback returns an owning lease");
            const std::filesystem::path localPath = materialized.localPath;
            require(!localPath.empty() && std::filesystem::exists(localPath),
                "fallback materialized file exists while the lease is held");
            if (!localPath.empty() && std::filesystem::exists(localPath))
            {
                const auto relative = std::filesystem::canonical(localPath).lexically_relative(
                    std::filesystem::canonical(root));
                require(!relative.empty() && *relative.begin() == "..",
                    "fallback materialized file is outside the fixture root");
                require(readText(localPath) == payload, "fallback materialized bytes match the payload");
            }
            materialized.lease.reset();
            require(!std::filesystem::exists(localPath), "resetting the fallback lease removes its file");
        }
    }

    for (const bool cannotList : { false, true })
    {
        // The bridge requests the same fields regardless of the route's listing capability.
        const std::string label = cannotList ? "stat fields (route cannot list)" : "stat fields";
        test_support::StatFlagsProbe probe;
        probe.routeCannotList = cannotList;
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), label + " registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, root, message);
        require(message.empty(), label + " file stack builds: " + message);
        auto wrapped = test_support::wrapRecordingStats(handle, probe, message);
        require(message.empty(), label + " recording layer builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(wrapped);
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok() && bridge, label + " bridge initializes: " + status.message);
        if (status.ok() && bridge)
        {
            const auto present = bridge->statExistence(address);
            require(present.status.ok(), label + ": existence stat finds an existing object: " + present.status.message);
            require(probe.stats == 1, label + ": existing object takes one existence stat");
            const auto missing = bridge->statExistence(test_support::fileUrl(root / "OmniPBR.mdl"));
            require(missing.status.code == StorageErrorCode::NotFound,
                label + ": existence stat reports a missing object as NotFound: " + missing.status.message);
            require(probe.stats == 2, label + ": each existence stat is one stat of the stack");

            const auto metadata = bridge->stat(address);
            require(metadata.status.ok(), label + ": metadata stat succeeds: " + metadata.status.message);
            require(metadata.metadata && metadata.metadata->mtimeUnixNanos.has_value(),
                label + ": the metadata stat reports the modification time");
            require(probe.stats == 3, label + ": metadata takes one stat");

            const auto mtime = bridge->statFields(address, StorageStatFields::ModificationTime);
            require(mtime.status.ok() && probe.stats == 4, label + ": modification time takes one successful stat");
            const auto sizeAndTag = bridge->statFields(address, StorageStatFields::Size | StorageStatFields::EntityTag);
            require(sizeAndTag.status.ok() && probe.stats == 5, label + ": size and entity tag take one successful stat");

            constexpr auto sizeBit = OvStoragePlugin_InfoFields_SIZE_BITS;
            constexpr auto mtimeBit = OvStoragePlugin_InfoFields_MTIME_BITS;
            constexpr auto etagBit = OvStoragePlugin_InfoFields_ETAG_BITS;
            const std::vector<std::uint32_t> expected{ 0, 0, sizeBit | mtimeBit | etagBit, mtimeBit, sizeBit | etagBit };
            require(probe.fieldMasks() == expected, label + ": each stat requests exactly its caller's fields");
            require(probe.versionedAddress == 0, label + ": no stat sets versioned_address");
            require(probe.withoutOptions == 0, label + ": every stat carries options");
        }
    }

    {
        test_support::StatFlagsProbe probe;
        probe.routeCannotList = true;
        probe.withholdUnrequestedMtime = true;
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), "withheld-mtime registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, root, message);
        require(message.empty(), "withheld-mtime file stack builds: " + message);
        auto wrapped = test_support::wrapRecordingStats(handle, probe, message);
        require(message.empty(), "withheld-mtime recording layer builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(wrapped);
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok() && bridge, "withheld-mtime bridge initializes: " + status.message);
        if (status.ok() && bridge)
        {
            const auto existence = bridge->statExistence(address);
            require(existence.status.ok() && existence.metadata && !existence.metadata->mtimeUnixNanos.has_value(),
                "the existence stat arrives without its modification time");
            require(probe.stats == 1, "checking existence takes one stat");

            const auto metadata = bridge->stat(address);
            require(metadata.status.ok(), "metadata stat succeeds: " + metadata.status.message);
            require(metadata.metadata && metadata.metadata->mtimeUnixNanos.has_value()
                    && metadata.metadata->size == payload.size(),
                "the metadata stat supplies the modification time and size");
            require(probe.stats == 2, "requesting metadata takes one additional stat");

            const auto missing = bridge->stat(test_support::fileUrl(root / "OmniPBR.mdl"));
            require(missing.status.code == StorageErrorCode::NotFound,
                "a missing object's metadata stat is NotFound: " + missing.status.message);
            require(probe.stats == 3, "a missing object's metadata takes one stat");
        }
    }

    {
        const std::string label = "permissions-only stat";
        test_support::StatFlagsProbe probe;
        probe.permissionsOnStatOnly = true;
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), label + " registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, root, message);
        require(message.empty(), label + " file stack builds: " + message);
        auto wrapped = test_support::wrapRecordingStats(handle, probe, message);
        require(message.empty(), label + " recording layer builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(wrapped);
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok() && bridge, label + " bridge initializes: " + status.message);
        if (status.ok() && bridge)
        {
            const auto access = bridge->checkWriteAccess(address);
            require(access.outcome != StorageWriteAccessOutcome::Error, label + ": " + access.status.message);
            require(probe.stats == 1
                    && probe.fieldMasks() == std::vector<std::uint32_t>{ OvStoragePlugin_InfoFields_PERMISSIONS_BITS },
                label + ": checking write access issues one stat requesting only permissions");
            require(probe.versionedAddress == 0 && probe.withoutOptions == 0,
                label + ": the stat carries options with versioned_address unset");
        }
    }

    {
        // The default file connection routes by name. With the root gone,
        // the parent walk reaches an address outside that route. Preserve
        // NoRoute as Unsupported instead of granting access via an ancestor.
        const auto vanished = root / "vanished";
        std::filesystem::create_directory(vanished);
        std::string message;
        auto registry = test_support::createHostRegistry(message);
        require(message.empty(), "root-boundary registry initializes: " + message);
        auto handle = test_support::buildHostFileStack(registry, vanished, message);
        require(message.empty(), "root-boundary stack builds: " + message);
        OvStorageBridgeOptions options;
        options.layerHandle = std::move(handle);
        StorageStatus status;
        auto bridge = createOvStorageBridge(std::move(options), status);
        require(status.ok() && bridge, "root-boundary bridge initializes: " + status.message);
        std::filesystem::remove(vanished);
        if (status.ok() && bridge)
        {
            const auto access = bridge->checkWriteAccess(test_support::fileUrl(vanished / "child.usda"));
            require(access.outcome == StorageWriteAccessOutcome::Error
                    && access.status.code == StorageErrorCode::Unsupported,
                "vanished root preserves the provider's routing error: " + access.status.message);
        }
    }

    std::filesystem::remove_all(root);
    std::cout << "ovstorage bridge contract smoke: " << failures << " failure(s)\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
