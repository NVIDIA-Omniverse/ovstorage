// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "build_identity.hpp"
#include "process_modules.hpp"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <memory>
#include <type_traits>
#if defined(_MSC_VER)
#pragma comment(lib, "bcrypt.lib")
#endif
#else
#include "sha256.hpp"
#if defined(__linux__)
#include <link.h>
#endif
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <optional>
#include <string_view>
#include <utility>

namespace ovstorage::usd_resolver::capi
{
namespace
{

class Reader
{
public:
    Reader(std::ifstream& stream, std::uint64_t size) : stream_(&stream), size_(size) {}
#if defined(_WIN32)
    Reader(HANDLE file, std::uint64_t size) : file_(file), size_(size) {}
#endif

    std::uint64_t size() const { return size_; }

    std::optional<std::string> read(std::uint64_t offset, std::size_t length)
    {
        if (offset > size_ || length > size_ - offset)
            return std::nullopt;
        std::string bytes(length, '\0');
#if defined(_WIN32)
        if (file_)
        {
            LARGE_INTEGER position;
            position.QuadPart = static_cast<LONGLONG>(offset);
            DWORD received;
            if (length > MAXDWORD || !SetFilePointerEx(file_, position, nullptr, FILE_BEGIN) ||
                !ReadFile(file_, bytes.data(), static_cast<DWORD>(length), &received, nullptr) || received != length)
                return std::nullopt;
            return bytes;
        }
#endif
        if (stream_->bad())
            return std::nullopt;
        stream_->clear();
        if (!stream_->seekg(static_cast<std::streamoff>(offset)) ||
            !stream_->read(bytes.data(), static_cast<std::streamsize>(length)))
            return std::nullopt;
        return bytes;
    }

private:
    std::ifstream* stream_ = nullptr;
#if defined(_WIN32)
    HANDLE file_ = nullptr;
#endif
    std::uint64_t size_;
};

// Decode a field from a record already read in full, independent of host byte order.
std::uint64_t field(std::string_view bytes, std::size_t offset, std::size_t width, bool little)
{
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < width; ++i)
    {
        const auto index = offset + (little ? width - 1 - i : i);
        value = (value << 8) | static_cast<unsigned char>(bytes[index]);
    }
    return value;
}

std::string hex(std::string_view bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(2 * bytes.size());
    for (unsigned char byte : bytes)
    {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

std::uint64_t padded(std::uint64_t length, std::uint64_t alignment)
{
    return (length + alignment - 1) / alignment * alignment;
}

std::string elfNoteIdentity(std::string_view notes, bool little, std::uint64_t alignment)
{
    std::size_t cursor = 0;
    while (cursor + 12 <= notes.size())
    {
        const auto nameSize = field(notes, cursor, 4, little);
        const auto descSize = field(notes, cursor + 4, 4, little);
        const auto type = field(notes, cursor + 8, 4, little);
        // Both alignments are measured from the start of the current note.
        const auto descAt = cursor + padded(12 + nameSize, alignment);
        if (descAt + descSize > notes.size())
            break;
        if (type == 3 && nameSize == 4 && notes.substr(cursor + 12, 4) == std::string_view("GNU\0", 4) &&
            descSize != 0)
        {
            return "gnu-build-id:" + hex(notes.substr(static_cast<std::size_t>(descAt),
                                                      static_cast<std::size_t>(descSize)));
        }
        cursor = static_cast<std::size_t>(descAt + padded(descSize, alignment));
    }
    return {};
}

constexpr unsigned maxProgramHeaders = 4096;
constexpr unsigned maxNoteSize = 1u << 20;

#if defined(__linux__)
std::string mappedElfIdentity(const dl_phdr_info& module)
{
    if (module.dlpi_phnum > maxProgramHeaders)
        return {};
    const auto* begin = module.dlpi_phdr;
    const auto* end = begin + module.dlpi_phnum;
    for (const auto* note = begin; note != end; ++note)
    {
        if (note->p_type != PT_NOTE || !note->p_filesz || note->p_filesz > maxNoteSize)
            continue;
        // A PT_NOTE present in the file need not be mapped. Only read one
        // wholly contained in the readable bytes of a loaded segment.
        const auto readable = std::find_if(begin, end, [&](const auto& segment) {
            if (segment.p_type != PT_LOAD || !(segment.p_flags & PF_R) || note->p_vaddr < segment.p_vaddr)
                return false;
            const auto offset = note->p_vaddr - segment.p_vaddr;
            return offset <= segment.p_filesz && note->p_filesz <= segment.p_filesz - offset;
        });
        if (readable == end)
            continue;
        const auto* bytes = reinterpret_cast<const char*>(module.dlpi_addr + note->p_vaddr);
        auto identity = elfNoteIdentity({bytes, note->p_filesz}, __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__,
                                        note->p_align == 8 ? 8 : 4);
        if (!identity.empty())
            return identity;
    }
    return {};
}
#endif

std::string elfIdentity(Reader& reader)
{
    const auto ident = reader.read(0, 16);
    if (!ident || ((*ident)[4] != 1 && (*ident)[4] != 2) || ((*ident)[5] != 1 && (*ident)[5] != 2))
        return {};
    const bool wide = (*ident)[4] == 2;
    const bool little = (*ident)[5] == 1;
    const auto phoff = reader.read(wide ? 0x20 : 0x1c, wide ? 8 : 4);
    const auto sizes = reader.read(wide ? 0x36 : 0x2a, 4);
    if (!phoff || !sizes)
        return {};
    auto base = field(*phoff, 0, phoff->size(), little);
    const auto stride = field(*sizes, 0, 2, little);
    const auto count = field(*sizes, 2, 2, little);
    const std::size_t entrySize = wide ? 56 : 32;
    if (count > maxProgramHeaders || stride < entrySize)
        return {};
    for (std::uint64_t i = 0; i < count; ++i, base += stride)
    {
        const auto entry = reader.read(base, entrySize);
        if (!entry)
            return {};
        if (field(*entry, 0, 4, little) != 4) // PT_NOTE
            continue;
        const std::size_t width = wide ? 8 : 4;
        const auto size = field(*entry, wide ? 32 : 16, width, little);
        if (size > maxNoteSize)
            continue;
        const auto offset = field(*entry, wide ? 8 : 4, width, little);
        const auto notes = reader.read(offset, static_cast<std::size_t>(size));
        if (!notes)
            continue;
        const auto align = field(*entry, wide ? 48 : 28, width, little);
        auto identity = elfNoteIdentity(*notes, little, align == 8 ? 8 : 4);
        if (!identity.empty())
            return identity;
    }
    return {};
}

struct PeHeaders
{
    std::uint64_t sectionCount;
    std::uint64_t sectionTable;
    std::uint64_t optional;
    std::uint64_t directories;
    std::uint64_t directoryCount;
};

std::optional<PeHeaders> peHeaders(Reader& reader)
{
    const auto lfanew = reader.read(0x3c, 4);
    if (!lfanew)
        return std::nullopt;
    const auto pe = field(*lfanew, 0, 4, true);
    const auto header = reader.read(pe, 24); // signature and COFF file header
    if (!header || header->compare(0, 4, "PE\0\0", 4) != 0)
        return std::nullopt;
    const auto optional = pe + 24;
    const auto optionalSize = field(*header, 20, 2, true);
    const auto magic = reader.read(optional, 2);
    if (!magic || optional + optionalSize > reader.size())
        return std::nullopt;
    const auto format = field(*magic, 0, 2, true);
    if (format != 0x10b && format != 0x20b)
        return std::nullopt;
    const std::uint64_t directoryOffset = format == 0x20b ? 112 : 96;
    if (optionalSize < directoryOffset)
        return std::nullopt;
    const auto directories = optional + directoryOffset;
    const auto count = reader.read(directories - 4, 4);
    if (!count)
        return std::nullopt;
    return PeHeaders{field(*header, 6, 2, true), optional + optionalSize, optional, directories,
                     std::min(field(*count, 0, 4, true), (optionalSize - directoryOffset) / 8)};
}

std::string peCodeView(Reader& reader, const PeHeaders& headers)
{
    if (headers.directoryCount <= 6 || headers.sectionCount > 96)
        return {};
    const auto debug = reader.read(headers.directories + 6 * 8, 8);
    if (!debug)
        return {};
    const auto rva = field(*debug, 0, 4, true);
    if (!rva)
        return {};
    std::optional<std::uint64_t> debugOffset;
    for (std::uint64_t i = 0; i < headers.sectionCount; ++i)
    {
        const auto section = reader.read(headers.sectionTable + 40 * i + 8, 16);
        if (!section)
            return {};
        const auto address = field(*section, 4, 4, true);
        const auto extent = std::max(field(*section, 0, 4, true), field(*section, 8, 4, true));
        if (address <= rva && rva < address + extent)
        {
            debugOffset = field(*section, 12, 4, true) + (rva - address);
            break;
        }
    }
    if (!debugOffset)
        return {};
    const auto entries = std::min<std::uint64_t>(64, field(*debug, 4, 4, true) / 28);
    for (std::uint64_t i = 0; i < entries; ++i)
    {
        const auto entry = reader.read(*debugOffset + 28 * i, 28);
        if (!entry)
            return {};
        if (field(*entry, 12, 4, true) != 2 || field(*entry, 16, 4, true) < 24)
            continue;
        auto record = reader.read(field(*entry, 24, 4, true), 24);
        if (!record || record->compare(0, 4, "RSDS") != 0)
            continue;
        // The GUID starts with three little-endian integers, then eight literal bytes.
        std::reverse(record->begin() + 4, record->begin() + 8);
        std::reverse(record->begin() + 8, record->begin() + 10);
        std::reverse(record->begin() + 10, record->begin() + 12);
        char age[8];
        const auto end = std::to_chars(age, age + sizeof(age), field(*record, 20, 4, true), 16).ptr;
        return "pe-pdb:" + hex(std::string_view(*record).substr(4, 16)) + std::string(age, end);
    }
    return {};
}

#if defined(_WIN32)
class Sha256
{
public:
    Sha256()
    {
        if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
            ready_ = BCRYPT_SUCCESS(BCryptCreateHash(algorithm_, &hash_, nullptr, 0, nullptr, 0, 0));
    }

    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    ~Sha256()
    {
        if (hash_)
            BCryptDestroyHash(hash_);
        if (algorithm_)
            BCryptCloseAlgorithmProvider(algorithm_, 0);
    }

    bool update(std::string_view bytes)
    {
        // BCryptHashData takes a mutable pointer to its input-only buffer.
        auto* data = reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data()));
        return ready_ && BCRYPT_SUCCESS(BCryptHashData(hash_, data, static_cast<ULONG>(bytes.size()), 0));
    }

    bool finish(std::array<unsigned char, 32>& digest)
    {
        return ready_ && BCRYPT_SUCCESS(BCryptFinishHash(hash_, digest.data(), static_cast<ULONG>(digest.size()), 0));
    }

private:
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    bool ready_ = false;
};
#endif

BuildIdentityResult peAuthenticode(Reader& reader, const PeHeaders& headers)
{
    // Half-open exclusions in file order. The certificate directory holds a file offset, unlike the debug RVA.
    struct Range
    {
        std::uint64_t begin, end;
    };
    std::array<Range, 4> excluded{};
    excluded[0] = {headers.optional + 64, headers.optional + 68}; // CheckSum
    std::size_t count = 1;
    bool signedImage = false;
    if (headers.directoryCount > 4)
    {
        const auto security = headers.directories + 4 * 8;
        excluded[count++] = {security, security + 8};
        const auto certificates = reader.read(security, 8);
        if (!certificates)
            return {{}, "could not read PE certificate directory"};
        const auto offset = field(*certificates, 0, 4, true);
        const auto size = field(*certificates, 4, 4, true);
        if (size && offset >= security + 8 && offset + size <= reader.size())
        {
            excluded[count++] = {offset, offset + size};
            signedImage = true;
        }
    }
    excluded[count++] = {reader.size(), reader.size()}; // include the trailing overlay
    Sha256 hash;
    std::uint64_t cursor = 0;
    for (std::size_t i = 0; i < count; ++i)
    {
        while (cursor < excluded[i].begin)
        {
            const auto length = std::min<std::uint64_t>(excluded[i].begin - cursor, 1U << 20);
            const auto bytes = reader.read(cursor, static_cast<std::size_t>(length));
            if (!bytes)
                return {{}, "could not read PE image while hashing"};
            if (!hash.update(*bytes))
                return {{}, "could not update PE SHA-256 hash"};
            cursor += length;
        }
        cursor = excluded[i].end;
    }
    // Signing inserts zero bytes before appending the certificate to an unaligned image.
    constexpr char zeros[8]{};
    if (!signedImage && reader.size() % 8 &&
        !hash.update(std::string_view(zeros, 8 - reader.size() % 8)))
        return {{}, "could not update PE SHA-256 hash"};
    std::array<unsigned char, 32> digest;
    if (!hash.finish(digest))
        return {{}, "could not finish PE SHA-256 hash"};
    return {"pe-authenticode-sha256:" + hex({reinterpret_cast<const char*>(digest.data()), digest.size()}), {}};
}

std::string machoSlice(Reader& reader, std::uint64_t base)
{
    const auto magic = reader.read(base, 4);
    if (!magic)
        return {};
    const bool little = *magic == "\xcf\xfa\xed\xfe" || *magic == "\xce\xfa\xed\xfe";
    if (!little && *magic != "\xfe\xed\xfa\xcf" && *magic != "\xfe\xed\xfa\xce")
        return {};
    const bool wide = *magic == "\xcf\xfa\xed\xfe" || *magic == "\xfe\xed\xfa\xcf";
    const auto header = reader.read(base + 16, 8);
    if (!header)
        return {};
    const auto count = field(*header, 0, 4, little);
    if (count > 4096)
        return {};
    auto cursor = base + (wide ? 32 : 28);
    for (std::uint64_t i = 0; i < count; ++i)
    {
        const auto command = reader.read(cursor, 8);
        if (!command)
            return {};
        const auto size = field(*command, 4, 4, little);
        if (size < 8)
            return {};
        if (field(*command, 0, 4, little) == 0x1b && size >= 24) // LC_UUID
        {
            const auto uuid = reader.read(cursor + 8, 16);
            return uuid ? hex(*uuid) : std::string{};
        }
        cursor += size;
    }
    return {};
}

std::string machoIdentity(Reader& reader, std::string_view magic)
{
    const bool fat64 = magic == "\xca\xfe\xba\xbf";
    if (!fat64 && magic != "\xca\xfe\xba\xbe")
    {
        const auto uuid = machoSlice(reader, 0);
        return uuid.empty() ? std::string{} : "macho-uuid:" + uuid;
    }
    const auto countBytes = reader.read(4, 4);
    if (!countBytes)
        return {};
    const auto count = field(*countBytes, 0, 4, false);
    if (count == 0 || count >= 45) // Java class files share the fat magic.
        return {};
    std::string identity = "macho-uuid:";
    for (std::uint64_t i = 0; i < count; ++i)
    {
        const auto entry = reader.read(8 + i * (fat64 ? 32 : 20), fat64 ? 16 : 12);
        if (!entry)
            return {};
        const auto uuid = machoSlice(reader, field(*entry, 8, fat64 ? 8 : 4, false));
        if (uuid.empty())
            return {};
        identity += uuid;
    }
    return identity;
}

} // namespace

BuildIdentityResult readBuildIdentity(const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream)
        return {{}, "could not open library for reading"};
    const std::streamoff size = stream.tellg();
    if (size < 0)
        return {{}, "could not determine library size"};
    Reader reader(stream, static_cast<std::uint64_t>(size));
    const auto head = reader.read(0, 4);
    std::string identity;
    if (head && *head == "\x7f" "ELF")
        identity = elfIdentity(reader);
    else if (head && head->compare(0, 2, "MZ") == 0)
    {
        if (const auto headers = peHeaders(reader))
        {
            identity = peCodeView(reader, *headers);
            if (identity.empty() && stream)
                return peAuthenticode(reader, *headers);
        }
    }
    else if (head)
        identity = machoIdentity(reader, *head);
    if (!stream)
        return {{}, "could not read library"};
    return {std::move(identity), {}};
}

BuildIdentityResult readLoadedBuildIdentity(const LoadedModule& loaded)
{
#if defined(__linux__)
    struct Search
    {
        const void* baseAddress;
        BuildIdentityResult result;
    } search{loaded.baseAddress, {{}, "module is no longer loaded"}};
    dl_iterate_phdr([](dl_phdr_info* module, size_t, void* data) {
        auto& search = *static_cast<Search*>(data);
        if (reinterpret_cast<const void*>(module->dlpi_addr) != search.baseAddress)
            return 0;
        search.result = {mappedElfIdentity(*module), {}};
        if (search.result.identity.empty())
            search.result.reason = "no GNU build ID in the mapped image";
        return 1;
    }, &search);
    return search.result;
#elif defined(_WIN32)
    HMODULE pinned;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                            static_cast<LPCWSTR>(loaded.baseAddress), &pinned))
        return {{}, "module is no longer loaded"};
    const std::unique_ptr<std::remove_pointer_t<HMODULE>, decltype(&FreeLibrary)> image(pinned, FreeLibrary);

    HANDLE opened = CreateFileW(loaded.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    if (opened == INVALID_HANDLE_VALUE)
        return {{}, "could not open the loaded library for reading"};
    using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
    const Handle file(opened, CloseHandle);
    const Handle mapping(CreateFileMappingW(file.get(), nullptr, PAGE_READONLY, 0, 0, nullptr), CloseHandle);
    if (!mapping)
        return {{}, "could not map the library file for comparison"};
    const std::unique_ptr<void, decltype(&UnmapViewOfFile)> view(
        MapViewOfFile(mapping.get(), FILE_MAP_READ, 0, 0, 1), UnmapViewOfFile);

    // Compare backing files, including across hard links or a retargeted path.
    // Use only the verified open handle for the CodeView or Authenticode read.
    using CompareMappings = LONG (NTAPI*)(void*, void*);
    const auto compare = reinterpret_cast<CompareMappings>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtAreMappedFilesTheSame"));
    if (!view || !compare || compare(image.get(), view.get()) != 0)
        return {{}, "could not verify that the file backs the loaded image"};
    LARGE_INTEGER size;
    if (!GetFileSizeEx(file.get(), &size) || size.QuadPart < 0)
        return {{}, "could not determine library size"};
    Reader reader(file.get(), static_cast<std::uint64_t>(size.QuadPart));
    const auto headers = peHeaders(reader);
    if (!headers)
        return {{}, "invalid PE headers"};
    auto identity = peCodeView(reader, *headers);
    if (!identity.empty())
        return {std::move(identity), {}};
    return peAuthenticode(reader, *headers);
#else
    return readBuildIdentity(loaded.path);
#endif
}

} // namespace ovstorage::usd_resolver::capi
