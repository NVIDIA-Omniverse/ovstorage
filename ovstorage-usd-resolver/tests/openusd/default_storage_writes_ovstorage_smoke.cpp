// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// The process-default storage serves writes, and an explicit bind overrides it
// (D-0018, one-argument default registration), through two real
// file-backed ovstorage stacks over different roots, the same shape as:
//
//   set default storage `main` (process-wide)
//   stage  = Usd.Stage.Open(main-url);  edit; stage.Save()      # nothing bound
//   with other.bind():
//       stage2 = Usd.Stage.Open(other-url); edit; stage2.Save() # explicit bind
//
// Each save must land in its own root. Every deprecated scope must have the
// same unbound read/write behavior as the one-argument form. A last case
// shows the documented caveat: a write uses what is bound when it runs, not
// the storage the stage was opened with, so a stage opened under `other` and
// saved unbound lands in `main`'s root unless the host binds the stage's own
// context around the save.

#include "ovstorage_usd_resolver/host.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"

#include "support/platform.hpp"

#include <ovstorage_cxx17.hpp>

#include <pxr/base/arch/fileSystem.h>
#include <pxr/base/plug/registry.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{
namespace fs = std::filesystem;
namespace storage = ovstorage_cxx17;
namespace ovsr = ovstorage::usd_resolver;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
    std::cout << "PASS: " << message << '\n';
}

std::string readText(const fs::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream.is_open())
    {
        return {};
    }
    return { std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>() };
}

void writeText(const fs::path& path, const std::string& text)
{
    fs::create_directories(path.parent_path());
    std::ofstream(path, std::ios::binary) << text;
}

bool contains(const std::string& text, const std::string& needle)
{
    return text.find(needle) != std::string::npos;
}

// One storage per root. `main.invalid` and `other.invalid` are each routed by
// one storage only; `shared.invalid` is routed by both, to different roots.
struct Stack
{
    ovstorage_layer_handle_t* handle = nullptr;
    std::shared_ptr<ovsr::ResolverStorage> storage;

    void close()
    {
        if (storage)
        {
            storage->close();
            storage.reset();
        }
        ovstorage_destroy_layer_handle(handle);
        handle = nullptr;
    }
};

void buildStack(
    const storage::Registry& registry, Stack& stack, const std::string& ownHost, const fs::path& root)
{
    const auto rootUrl = ovsr::test_support::fileRootUrl(root);
    const std::string toml =
        "[ovstorage]\n"
        "root = \"alias\"\n\n"
        "[ovstorage.layers.alias]\n"
        "inner = \"file\"\n\n"
        "[[ovstorage.layers.alias.aliases]]\n"
        "from = \"http://" + ownHost + "/\"\n"
        "to = \"" + rootUrl + "own/\"\n\n"
        "[[ovstorage.layers.alias.aliases]]\n"
        "from = \"http://shared.invalid/\"\n"
        "to = \"" + rootUrl + "shared/\"\n\n"
        "[ovstorage.layers.file]\n\n"
        "[[ovstorage.connections]]\n"
        "backend_kind = \"file\"\n"
        "config = { root = \"" + rootUrl + "\" }\n";
    auto config = storage::StackConfig::from_toml_str(toml);
    require(config.ok(), "parse stack config for " + ownHost + ": " + config.status().to_string());
    auto built = storage::Stack::build(config.value(), registry);
    require(built.ok(), "build stack for " + ownHost + ": " + built.status().to_string());
    stack.handle = built.value().release();
    auto created = ovsr::createStorageForStack(stack.handle, ovsr::defaultResolverOptions());
    require(created.ok() && created.storage, "create storage for " + ownHost + ": " + created.status.message);
    stack.storage = std::move(created.storage);
}

const char* kScene = "#usda 1.0\ndef Xform \"Seed\"\n{\n}\n";

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3)
    {
        std::cerr << "usage: default_storage_writes_ovstorage_smoke "
                     "<plugin-resource-directory> <ovstorage-plugin-directory>\n";
        return EXIT_FAILURE;
    }

    fs::path scratch;
    storage::Registry registry;
    Stack mainStack;
    Stack otherStack;
    auto cleanup = [&] {
        ovsr::setDefaultResolverStorage(nullptr);
        mainStack.close();
        otherStack.close();
        if (!scratch.empty())
        {
            std::error_code error;
            fs::remove_all(scratch, error);
        }
    };

    try
    {
        scratch = ArchMakeTmpSubdir(ArchGetTmpDir(), "ovstorage-usd-default-writes");
        require(!scratch.empty(), "create exclusive scratch directory");
        const fs::path mainRoot = scratch / "main-root";
        const fs::path otherRoot = scratch / "other-root";
        const fs::path mainScene = mainRoot / "own" / "scene.usda";
        const fs::path otherScene = otherRoot / "own" / "scene.usda";
        const fs::path mainShared = mainRoot / "shared" / "scene.usda";
        const fs::path otherShared = otherRoot / "shared" / "scene.usda";
        for (const auto& path : { mainScene, otherScene, mainShared, otherShared })
        {
            writeText(path, kScene);
        }

        auto created = storage::Registry::create();
        require(created.ok(), "create ovstorage registry: " + created.status().to_string());
        registry = std::move(created).value();
        const auto plugin = fs::path(argv[2]) / ovsr::test_support::providerLibraryName("core");
        const auto loaded = registry.load_plugin(plugin.string());
        require(loaded.ok(), "load core provider: " + loaded.to_string());
        buildStack(registry, mainStack, "main.invalid", mainRoot);
        buildStack(registry, otherStack, "other.invalid", otherRoot);
        PlugRegistry::GetInstance().RegisterPlugins(argv[1]);

        const std::string mainUrl = "http://main.invalid/scene.usda";
        const std::string otherUrl = "http://other.invalid/scene.usda";
        const std::string sharedUrl = "http://shared.invalid/scene.usda";

        // One-argument registration: unbound open, edit and save.
        ovsr::setDefaultResolverStorage(mainStack.storage);
        {
            const auto stage = UsdStage::Open(mainUrl);
            require(static_cast<bool>(stage), "default storage: an unbound open succeeds");
            stage->DefinePrim(SdfPath("/FromDefault"), TfToken("Xform"));
            stage->Save();
            require(contains(readText(mainScene), "FromDefault"),
                "default storage: the unbound save lands in main's root");
            require(!contains(readText(otherScene), "FromDefault"), "default storage: other's root is untouched");
        }

        // Every deprecated scope has the same behavior, including the former
        // contexts-only and reads-only choices. Check actual provider bytes.
        for (const auto scope : { ovsr::DefaultStorageScope::ContextsOnly,
                                 ovsr::DefaultStorageScope::ContextsAndUnboundReads,
                                 ovsr::DefaultStorageScope::ContextsAndUnboundCalls })
        {
            ovsr::setDefaultResolverStorage(mainStack.storage, scope);
            const auto stage = UsdStage::Open(mainUrl);
            require(static_cast<bool>(stage), "every legacy scope serves the unbound stage open");
            if (stage)
            {
                const auto prim = "FromLegacy" + std::to_string(static_cast<int>(scope));
                stage->DefinePrim(SdfPath("/" + prim), TfToken("Xform"));
                require(stage->GetRootLayer()->Save(), "every legacy scope serves an unbound save");
                require(contains(readText(mainScene), prim), "the legacy-scoped save reaches the default root");
                require(!contains(readText(otherScene), prim), "the other root is untouched");
            }
        }
        ovsr::setDefaultResolverStorage(mainStack.storage);

        // An explicit bind of a different storage overrides the default.
        {
            ovsr::ScopedDefaultContext bound(otherStack.storage, "other");
            const auto stage2 = UsdStage::Open(otherUrl);
            require(static_cast<bool>(stage2), "bound storage: the open succeeds under the bind");
            stage2->DefinePrim(SdfPath("/FromOther"), TfToken("Xform"));
            stage2->Save();
            require(contains(readText(otherScene), "FromOther"), "bound storage: the save lands in other's root");
            require(!contains(readText(mainScene), "FromOther"), "bound storage: main's root is untouched");
        }
        require(!contains(readText(mainScene), "FromOther") && contains(readText(mainScene), "FromDefault"),
            "main's root holds only its own edit");

        // A write uses what is bound when it runs. `shared.invalid` is routed
        // by both storages, to different roots, so the root it lands in shows
        // which storage served the save.
        UsdStageRefPtr shared;
        {
            ovsr::ScopedDefaultContext bound(otherStack.storage, "other");
            shared = UsdStage::Open(sharedUrl);
        }
        require(static_cast<bool>(shared), "a stage opened under other's bind opens");
        if (shared)
        {
            shared->DefinePrim(SdfPath("/SavedUnbound"), TfToken("Xform"));
            shared->Save();
            require(contains(readText(mainShared), "SavedUnbound") && !contains(readText(otherShared), "SavedUnbound"),
                "a stage opened under other and saved unbound is written through the default, main");

            shared->DefinePrim(SdfPath("/SavedWithItsContext"), TfToken("Xform"));
            {
                ArResolverContextBinder binder(shared->GetPathResolverContext());
                shared->Save();
            }
            require(contains(readText(otherShared), "SavedWithItsContext")
                        && !contains(readText(mainShared), "SavedWithItsContext"),
                "binding the stage's own context around the save writes through the storage it was opened with");
        }
        shared.Reset();

        cleanup();
        return EXIT_SUCCESS;
    }
    catch (const std::exception& error)
    {
        std::cerr << "FAIL: " << error.what() << '\n';
        cleanup();
        return EXIT_FAILURE;
    }
}
