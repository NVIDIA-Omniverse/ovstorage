// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/diagnosticMgr.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"

#include <cstdlib>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

struct Warning
{
    std::string message;
    std::thread::id thread;
};

class WarningRecorder final : public TfDiagnosticMgr::Delegate
{
public:
    WarningRecorder() { TfDiagnosticMgr::GetInstance().AddDelegate(this); }
    ~WarningRecorder() override { TfDiagnosticMgr::GetInstance().RemoveDelegate(this); }
    WarningRecorder(const WarningRecorder&) = delete;
    WarningRecorder& operator=(const WarningRecorder&) = delete;

    void IssueWarning(const TfWarning& warning) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_warnings.push_back({ warning.GetCommentary(), std::this_thread::get_id() });
    }
    void IssueError(const TfError&) override {}
    void IssueStatus(const TfStatus&) override {}
    void IssueFatalError(const TfCallContext&, const std::string&) override { std::abort(); }

    std::vector<Warning> takeWarnings()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<Warning> result;
        result.swap(m_warnings);
        return result;
    }

private:
    std::mutex m_mutex;
    std::vector<Warning> m_warnings;
};

std::vector<std::string> takeErrors(TfErrorMark& mark)
{
    std::vector<std::string> errors;
    for (const auto& error : mark)
    {
        errors.push_back(error.GetCommentary());
    }
    mark.Clear();
    return errors;
}

void requireNoSecrets(const std::string& text)
{
    for (const auto* secret : { "alice", "secret-pass", "sig0123", "cred456" })
    {
        require(text.find(secret) == std::string::npos,
            "diagnostic/trace omits credential " + std::string(secret));
    }
}

void requireDiagnostic(
    const std::string& text,
    const std::string& code,
    const std::string& identifier,
    const std::string& providerMessage)
{
    require(text.find(code) != std::string::npos, "diagnostic names " + code);
    require(text.find(identifier) != std::string::npos, "diagnostic includes redacted identifier");
    require(text.find(providerMessage) != std::string::npos, "diagnostic includes redacted provider message");
    requireNoSecrets(text);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    using namespace ovstorage::usd_resolver;
    using test_support::FakeStorageBridge;
    auto options = defaultResolverOptions();
    const std::string scheme = options.remoteUriSchemes.front();
    const std::string identifier = scheme +
        "://alice:secret-pass@example.com/scene/locked.usd?X-Amz-Signature=sig0123&X-Amz-Credential=cred456";
    const std::string redactedIdentifier = scheme + "://example.com/scene/locked.usd?<redacted>";
    const std::string providerMessage =
        "provider refused (100%): https://alice:secret-pass@provider.example.com/fetch?signature=sig0123&credential=cred456";
    const std::string redactedMessage =
        "provider refused (100%): https://provider.example.com/fetch?<redacted>";
    const auto denied = StorageStatus::error(StorageErrorCode::PermissionDenied, providerMessage);

    auto objects = std::make_shared<test_support::ObjectMap>();
    (*objects)[identifier] = test_support::bytes("#usda 1.0\n");
    FakeStorageBridge* bridge = nullptr;
    options.storageBridgeFactory = [objects, &bridge]() {
        auto result = std::make_unique<FakeStorageBridge>(objects);
        bridge = result.get();
        return result;
    };
    std::mutex traceMutex;
    std::vector<ResolverTraceEvent> traces;
    options.traceSink = [&](const ResolverTraceEvent& event) {
        std::lock_guard<std::mutex> lock(traceMutex);
        traces.push_back(event);
    };
    auto takeTraces = [&]() {
        std::lock_guard<std::mutex> lock(traceMutex);
        std::vector<ResolverTraceEvent> result;
        result.swap(traces);
        return result;
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok() && bridge != nullptr, "storage captures fake bridge");
    if (!storage.ok() || bridge == nullptr)
    {
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    ArResolver& resolver = ArGetResolver();
    const auto context = makeOpenUsdResolverContext(storage.storage, "open-asset-diagnostics-smoke");
    WarningRecorder recorder;
    {
        ArResolverContextBinder binder(context);
        bridge->setMaterializeStatusOverride(denied);
        TfErrorMark mark;
        require(!resolver.OpenAsset(ArResolvedPath(identifier)), "PermissionDenied returns no asset");
        const auto errors = takeErrors(mark);
        require(errors.size() == 1, "PermissionDenied posts exactly one error");
        for (const auto& error : errors)
        {
            requireDiagnostic(error, "permission_denied", redactedIdentifier, redactedMessage);
        }
        require(recorder.takeWarnings().empty(), "PermissionDenied posts no warning");
        require(bridge->materializeCallCount() == 1, "override still counts materialization");

        const auto events = takeTraces();
        require(events.size() == 3, "failure preserves raw-input and begin/end traces");
        if (events.size() == 3)
        {
            require(events[0].operation == "open_asset.raw_input", "raw-input trace operation is unchanged");
            require(events[0].identifier == redactedIdentifier, "raw-input trace identifier is redacted");
            require(events[1].operation == "open_asset.begin", "begin trace operation is unchanged");
            require(events[1].status.ok(), "begin trace status is unchanged");
            require(events[1].identifier == redactedIdentifier, "begin trace identifier is redacted");
            const auto& end = events[2];
            require(end.operation == "open_asset.end", "end trace operation is unchanged");
            require(end.status.code == StorageErrorCode::PermissionDenied, "end trace retains failure code");
            require(end.identifier == redactedIdentifier, "end trace identifier is redacted");
            require(end.status.message == redactedMessage, "end trace status message is redacted");
            require(end.message == redactedMessage, "end trace detail is redacted");
        }
        for (const auto& event : events)
        {
            requireNoSecrets(event.identifier);
            requireNoSecrets(event.status.message);
            requireNoSecrets(event.message);
        }
    }
    {
        ArResolverContextBinder binder(context);
        bridge->setMaterializeStatusOverride(StorageStatus::error(StorageErrorCode::NotFound, providerMessage));
        TfErrorMark mark;
        require(!resolver.OpenAsset(ArResolvedPath(identifier)), "NotFound returns no asset");
        require(mark.IsClean(), "NotFound posts no error");
        mark.Clear();
        const auto warnings = recorder.takeWarnings();
        require(warnings.size() == 1, "NotFound posts exactly one warning");
        for (const auto& warning : warnings)
        {
            requireDiagnostic(warning.message, "not_found", redactedIdentifier, redactedMessage);
            require(warning.thread == std::this_thread::get_id(), "warning is delivered on calling thread");
        }
    }
    {
        ArResolverContextBinder binder(context);
        bridge->setMaterializeStatusOverride(std::nullopt);
        TfErrorMark mark;
        const auto asset = resolver.OpenAsset(ArResolvedPath(identifier));
        require(static_cast<bool>(asset), "clearing override restores successful materialization");
        require(mark.IsClean(), "success posts no error");
        mark.Clear();
        require(recorder.takeWarnings().empty(), "success posts no warning");
    }
    {
        bridge->setMaterializeStatusOverride(denied);
        TfErrorMark mainMark;
        bool workerOpened = false;
        std::vector<std::string> workerErrors;
        std::thread worker([&]() {
            ArResolverContextBinder binder(context);
            TfErrorMark workerMark;
            workerOpened = static_cast<bool>(resolver.OpenAsset(ArResolvedPath(identifier)));
            workerErrors = takeErrors(workerMark);
        });
        worker.join();
        require(!workerOpened, "worker PermissionDenied returns no asset");
        require(workerErrors.size() == 1, "worker mark receives exactly one error");
        for (const auto& error : workerErrors)
        {
            requireDiagnostic(error, "permission_denied", redactedIdentifier, redactedMessage);
        }
        require(mainMark.IsClean(), "worker failure leaves main-thread mark clean");
        mainMark.Clear();
        require(recorder.takeWarnings().empty(), "worker PermissionDenied posts no warning");
    }
    takeTraces();
    const auto calls = bridge->materializeCallCount();
    auto openWithoutStorage = [&](const std::string& path) {
        TfErrorMark mark;
        require(!resolver.OpenAsset(ArResolvedPath(path)), "read without storage returns no asset");
        return takeErrors(mark);
    };
    auto requireFirstError = [&](const std::string& cause) {
        const auto errors = openWithoutStorage(identifier);
        require(errors.size() == 1, "first read posts exactly one error for " + cause);
        for (const auto& error : errors)
        {
            require(error.find("no ovstorage storage reaches this thread") != std::string::npos,
                "error explains why the read failed");
            require(error.find(cause) != std::string::npos, "error names cause: " + cause);
            require(error.find("first open") != std::string::npos, "error explains how long to keep storage bound");
            require(error.find("for calls with no ovstorage context bound, register a process default") != std::string::npos,
                "error limits the process-default remedy to unbound calls");
            require(error.find("setDefaultResolverStorage(storage)") != std::string::npos, "error names the canonical C++ registration");
            require(error.find("set_default_storage(storage)") != std::string::npos, "error names the canonical Python registration");
            require(error.find(redactedIdentifier) != std::string::npos, "error includes redacted identifier");
            requireNoSecrets(error);
        }
    };

    setDefaultResolverStorage(nullptr);
    requireFirstError("no process default is registered");
    require(openWithoutStorage(identifier).empty(), "repeat unbound read posts no error");
    require(openWithoutStorage(scheme + "://example.com/scene/other.usd").empty(),
        "another identifier with the same cause posts no error");
    std::vector<std::string> workerErrors;
    std::thread worker([&]() { workerErrors = openWithoutStorage(identifier); });
    worker.join();
    require(workerErrors.empty(), "another thread with the same cause receives no error");

    setDefaultResolverStorage(storage.storage);
    {
        ScopedDefaultContext scope(nullptr, "explicit-null");
        requireFirstError("has no storage");
        require(openWithoutStorage(identifier).empty(), "repeat read with a bound null context posts no error");
    }
    setDefaultResolverStorage(nullptr);
    require(recorder.takeWarnings().empty(), "reads without storage post no warnings");
    require(bridge->materializeCallCount() == calls, "reads without storage do not materialize");
    require(takeTraces().empty(), "reads without storage emit no storage traces");

    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
