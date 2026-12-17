// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "../../src/platform.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

// SDK-free fake materialization leases. TemporaryFile::create produces names
// ovstorage-usd-resolver-<pid>-<nonce>-<seq>.<ext>. identifierExtension returns
// a dot-less suffix, which TemporaryFile::create validates against [A-Za-z0-9_-]
// (at most 64 characters); an empty suffix produces a name without an extension.
namespace ovstorage::usd_resolver::test_support
{

class FakeLocalLease final : public LocalLeaseHandle
{
public:
    explicit FakeLocalLease(std::unique_ptr<detail::TemporaryFile> file)
        : m_file(std::move(file))
    {
    }

    FakeLocalLease(const FakeLocalLease&) = delete;
    FakeLocalLease& operator=(const FakeLocalLease&) = delete;

private:
    // Ownership comes from exclusive creation, so destruction can only remove
    // this process's own file. A nullptr file is legal and inert.
    std::unique_ptr<detail::TemporaryFile> m_file;
};

inline std::unique_ptr<detail::TemporaryFile> createFakeLeaseFile(
    std::string_view identifier, const std::vector<std::uint8_t>& bytes,
    std::error_code& error)
{
    error.clear();
    const auto dir = std::filesystem::temp_directory_path(error);
    if (error)
        return nullptr;
    auto file = detail::TemporaryFile::create(dir, identifierExtension(identifier), error);
    if (!file)
        return nullptr;
    if (!bytes.empty()
        && std::fwrite(bytes.data(), 1, bytes.size(), file->stream()) != bytes.size())
    {
        error = std::make_error_code(std::errc::io_error);
        return nullptr;
    }
    if (!file->close())
    {
        error = std::make_error_code(std::errc::io_error);
        return nullptr;
    }
    return file;
}

inline std::string fakeLeasePathString(const detail::TemporaryFile& file)
{
    return detail::pathToUtf8(file.path());
}

} // namespace ovstorage::usd_resolver::test_support
