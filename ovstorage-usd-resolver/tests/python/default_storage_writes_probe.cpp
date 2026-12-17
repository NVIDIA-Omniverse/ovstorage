// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// Test-only USD host for the Python default-storage test. The nopy SDK has no
// `pxr` Python bindings, so the stage work of the issue's example runs here
// while Python drives the storages, the default and the bind. This code binds
// nothing itself.
#include <pxr/base/tf/diagnosticMgr.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <atomic>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>

#if defined(_WIN32)
#define PROBE_API extern "C" __declspec(dllexport)
#else
#define PROBE_API extern "C" __attribute__((visibility("default")))
#endif

// Start observation before any compatibility call, then read the process
// count. This uses native Tf diagnostics, including with the nopy SDK.
PROBE_API int ovs_test_default_scope_warning_count()
{
    class Recorder final : public PXR_NS::TfDiagnosticMgr::Delegate
    {
    public:
        Recorder() { PXR_NS::TfDiagnosticMgr::GetInstance().AddDelegate(this); }
        ~Recorder() override { PXR_NS::TfDiagnosticMgr::GetInstance().RemoveDelegate(this); }
        void IssueError(const PXR_NS::TfError&) override {}
        void IssueStatus(const PXR_NS::TfStatus&) override {}
        void IssueFatalError(const PXR_NS::TfCallContext&, const std::string&) override { std::abort(); }
        void IssueWarning(const PXR_NS::TfWarning& warning) override
        {
            if (warning.GetCommentary().find("DefaultStorageScope") != std::string::npos) ++count;
        }
        std::atomic<int> count{0};
    };
    static Recorder recorder;
    return recorder.count;
}

// Open `uri`, define `/<prim>` and save: Usd.Stage.Open, DefinePrim, Save.
// Returns 1 on success, 0 when the open fails and -1 when the open succeeds but
// the save is refused (the layer is still dirty), so a test can tell a read
// that works from a write that does not.
PROBE_API int ovs_test_open_define_save(const char* uri, const char* prim)
{
    try
    {
        auto stage = PXR_NS::UsdStage::Open(uri);
        if (!stage)
        {
            std::cerr << "open failed: " << uri << '\n';
            return 0;
        }
        stage->DefinePrim(PXR_NS::SdfPath(std::string("/") + prim), PXR_NS::TfToken("Xform"));
        stage->Save();
        return stage->GetRootLayer()->IsDirty() ? -1 : 1;
    }
    catch (const std::exception& error)
    {
        std::cerr << "open/define/save failed: " << error.what() << '\n';
        return 0;
    }
}
