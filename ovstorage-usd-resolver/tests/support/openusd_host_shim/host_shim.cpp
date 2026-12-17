// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "host_shim.h"

#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/primSpec.h>
#include <pxr/usd/usd/stage.h>

#include <memory>
#include <new>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#include <filesystem>
#else
#include <dlfcn.h>
#endif

namespace {
std::string openUsdLibraryPath()
{
    // The manifest identifies usd, which is a separate library from ar in a split SDK.
    const auto usdSymbol = &PXR_NS::UsdStage::GetGlobalVariantFallbacks;
#if defined(_WIN32)
    HMODULE module;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(usdSymbol), &module))
        return {};
    std::wstring path(MAX_PATH, L'\0');
    for (;;)
    {
        const DWORD size = GetModuleFileNameW(module, path.data(), static_cast<DWORD>(path.size()));
        if (!size)
            return {};
        if (size < path.size())
        {
            path.resize(size);
            return std::filesystem::path(path).u8string();
        }
        path.resize(path.size() * 2);
    }
#else
    Dl_info info{};
    if (dladdr(reinterpret_cast<const void*>(usdSymbol), &info) && info.dli_fname)
        return info.dli_fname;
    return {};
#endif
}

bool clean(PXR_NS::TfErrorMark& errors)
{
    if (errors.IsClean())
        return true;
    errors.Clear();
    return false;
}
} // namespace

const char* ovs_test_host_openusd_library_path(void)
{
    static const std::string path = openUsdLibraryPath();
    return path.empty() ? nullptr : path.c_str();
}

int ovs_test_host_touch_resolver(void)
{
    PXR_NS::TfErrorMark errors;
    (void)PXR_NS::ArGetResolver();
    return clean(errors);
}

const char* ovs_test_host_primary_resolver_type(void)
{
    return PXR_NS::TfType::Find(PXR_NS::ArGetUnderlyingResolver()).GetTypeName().c_str();
}

int ovs_test_host_open_layer(const char* url)
{
    PXR_NS::TfErrorMark errors;
    const auto layer = url ? PXR_NS::SdfLayer::FindOrOpen(url) : nullptr;
    return clean(errors) && layer;
}

int ovs_test_host_write_usdc(const char* path)
{
    PXR_NS::TfErrorMark errors;
    const auto layer = path ? PXR_NS::SdfLayer::CreateNew(path, {{"format", "usdc"}}) : nullptr;
    const bool saved = layer && PXR_NS::SdfPrimSpec::New(layer, "Root", PXR_NS::SdfSpecifierDef) && layer->Save();
    return clean(errors) && saved;
}

void* ovs_test_host_open_stage(const char* url)
{
    PXR_NS::TfErrorMark errors;
    const auto stage = url ? PXR_NS::UsdStage::Open(url) : nullptr;
    return clean(errors) && stage ? new (std::nothrow) PXR_NS::UsdStageRefPtr(stage) : nullptr;
}

void ovs_test_host_close_stage(void* stage)
{
    delete static_cast<PXR_NS::UsdStageRefPtr*>(stage);
}

void* ovs_test_host_open_asset(const char* url)
{
    PXR_NS::TfErrorMark errors;
    auto& resolver = PXR_NS::ArGetResolver();
    const auto resolved = url ? resolver.Resolve(url) : PXR_NS::ArResolvedPath();
    auto asset = resolved.empty() ? nullptr : resolver.OpenAsset(resolved);
    return clean(errors) && asset ? new (std::nothrow) std::shared_ptr<PXR_NS::ArAsset>(std::move(asset)) : nullptr;
}

void ovs_test_host_close_asset(void* asset)
{
    delete static_cast<std::shared_ptr<PXR_NS::ArAsset>*>(asset);
}
