// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#include "../support/platform.hpp"
#include "../openusd/support/fake_storage_bridge.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"

#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/sdf/assetPath.h>
#include <pxr/usd/usd/attribute.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <atomic>
#include <cstddef>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#if defined(_WIN32)
#define PROBE_API extern "C" __declspec(dllexport)
#else
#define PROBE_API extern "C" __attribute__((visibility("default")))
#endif

namespace ovsr = ovstorage::usd_resolver;
namespace support = ovsr::test_support;
namespace fs = std::filesystem;

namespace
{
fs::path rootDirectory;
std::atomic<unsigned> fileRouteQueries{0};

class RecordingBridge final : public ovsr::StorageBridge
{
public:
    explicit RecordingBridge(std::shared_ptr<support::ObjectMap> objects) : m_inner(std::move(objects)) {}

    bool routesIdentifier(std::string_view identifier) const override
    {
        if (identifier.rfind("file:", 0) == 0)
        {
            ++fileRouteQueries;
        }
        return identifier.rfind("file:///", 0) == 0;
    }
    ovsr::StorageCapabilities capabilities() const override { return m_inner.capabilities(); }
    ovsr::StorageStatResult stat(std::string_view identifier) override { return m_inner.stat(identifier); }
    ovsr::StorageReadResult read(const ovsr::StorageReadRequest& request) override { return m_inner.read(request); }
    ovsr::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        return m_inner.materialize(identifier);
    }
    ovsr::StorageWriteResult write(const ovsr::StorageWriteRequest& request) override { return m_inner.write(request); }

private:
    support::FakeStorageBridge m_inner;
};

void writeFile(const fs::path& path, const std::string& text)
{
    fs::create_directories(path.parent_path());
    std::ofstream stream;
    stream.exceptions(std::ios::failbit | std::ios::badbit);
    stream.open(path, std::ios::binary);
    stream << text;
    stream.close();
}
} // namespace

PROBE_API int ovs_test_setup(const char* scratch)
{
    try
    {
        const auto directory = fs::u8path(scratch);
        rootDirectory = directory / "A";
        const auto root = rootDirectory / "root.usda";
        const auto sub = directory / "B" / "sub.usda";
        const std::string rootText = "#usda 1.0\n(\n    subLayers = [@../B/sub.usda@]\n)\n";
        const std::string subText = "#usda 1.0\ndef \"Sub\"\n{\n    asset tex = @near-root.png@\n"
                                    "    asset mdl = @OmniPBR.mdl@\n}\n";
        writeFile(root, rootText);
        writeFile(sub, subText);
        writeFile(rootDirectory / "near-root.png", "png");
        writeFile(directory / "mdl" / "OmniPBR.mdl", "mdl 1.0;\n");

        auto objects = std::make_shared<support::ObjectMap>();
        (*objects)[support::fileUrl(root)] = support::bytes(rootText);
        (*objects)[support::fileUrl(sub)] = support::bytes(subText);
        fileRouteQueries = 0;
        auto options = ovsr::defaultResolverOptions();
        options.storageBridgeFactory = [objects] { return std::make_unique<RecordingBridge>(objects); };
        auto created = ovsr::createResolverStorage(std::move(options));
        if (!created.ok())
        {
            std::cerr << "storage creation failed: " << created.status.message << '\n';
            return 0;
        }
        ovsr::setDefaultResolverStorage(created.storage);
        return 1;
    }
    catch (const std::exception& error)
    {
        std::cerr << "routing fixture setup failed: " << error.what() << '\n';
        return 0;
    }
}

PROBE_API int ovs_test_open_local_stage()
{
    try
    {
        const auto stage = PXR_NS::UsdStage::Open(support::pathToUtf8(rootDirectory / "root.usda"));
        const auto primary = PXR_NS::TfType::Find(PXR_NS::ArGetUnderlyingResolver());
        if (primary != PXR_NS::TfType::FindByName(ovsr::kPrimaryResolverTypeName))
        {
            std::cerr << "unexpected primary resolver: " << primary.GetTypeName() << '\n';
            return -2;
        }
        const auto sub = stage ? stage->GetPrimAtPath(PXR_NS::SdfPath("/Sub")) : PXR_NS::UsdPrim();
        if (!sub)
        {
            std::cerr << "the root layer did not compose /Sub\n";
            return -1;
        }

        // The sublayer authors the bare texture name in B. Only the root layer's A directory has it.
        const auto tex = sub.GetAttribute(PXR_NS::TfToken("tex"));
        PXR_NS::SdfAssetPath asset;
        std::error_code error;
        if (!tex || !tex.Get(&asset) ||
            !fs::equivalent(fs::u8path(asset.GetResolvedPath()), rootDirectory / "near-root.png", error))
        {
            std::cerr << "unexpected /Sub.tex path: " << asset.GetResolvedPath() << '\n';
            return -1;
        }
        return fileRouteQueries.load() ? 1 : 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "stage open failed: " << error.what() << '\n';
        return -1;
    }
}

PROBE_API int ovs_test_resolve(const char* name, char* out, std::size_t cap)
{
    try
    {
        const std::string path = PXR_NS::ArGetResolver().Resolve(name).GetPathString();
        if (path.size() >= cap)
        {
            return 0;
        }
        std::memcpy(out, path.c_str(), path.size() + 1);
        return 1;
    }
    catch (const std::exception& error)
    {
        std::cerr << "resolve failed: " << error.what() << '\n';
        return 0;
    }
}

PROBE_API void ovs_test_teardown()
{
    ovsr::setDefaultResolverStorage(nullptr);
}
