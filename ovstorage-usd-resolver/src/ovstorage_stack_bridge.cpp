// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"

#include "ovstorage_cxx17.hpp"
#include "ovstorage_error.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "platform.hpp"
#include "write_access_parent.hpp"
#include "write_message.hpp"

// Route selection belongs to ovstorage. Data operations are handed directly
// to the host-provided Stack, and per-address capability/ownership
// questions use `root_info_for()`, which shares ovstorage's canonical router.
// `list_address_roots()` remains an advisory aggregate-capability snapshot.
// Stack composition itself is ovstorage's responsibility. Per-backend
// option fields (`file_root`, `enableHttp`, `enableS3`, ...) do not
// exist on `OvStorageBridgeOptions`. The bridge either adopts a
// pre-built `Stack` supplied by the host, or delegates to
// ovstorage's StackConfig loader via `configPath`. StackConfig accepts
// a caller-owned Registry and never discovers plugins, so the latter
// path may load a caller-selected trusted plugin directory without
// interpreting provider kinds or URI schemes.

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver
{
namespace
{

namespace ov = ovstorage_cxx17;

StorageStatus storageError(const ov::Status& status)
{
    return StorageStatus::error(detail::mapOvstorageError(status), status.message);
}

constexpr std::size_t kMaxWriteAccessParentLevels = 8;

StorageStatus setupError(const ov::Status& status, std::string_view context)
{
    std::string message(context);
    if (!status.message.empty())
    {
        message += ": ";
        message += status.message;
    }
    auto code = detail::mapOvstorageError(status);
    // A missing configuration file, credential or plugin is never evidence
    // about a USD object, even when the setup API calls it NotFound.
    if (code == StorageErrorCode::NotFound)
        code = StorageErrorCode::Unsupported;
    return StorageStatus::error(code, std::move(message));
}

ov::InfoFields toInfoFields(StorageStatFields fields)
{
    auto result = ov::InfoFields::none;
    if ((fields & StorageStatFields::Size) != StorageStatFields::None)
    {
        result = result | ov::InfoFields::size;
    }
    if ((fields & StorageStatFields::EntityTag) != StorageStatFields::None)
    {
        result = result | ov::InfoFields::etag;
    }
    if ((fields & StorageStatFields::ModificationTime) != StorageStatFields::None)
    {
        result = result | ov::InfoFields::mtime;
    }
    return result;
}

StorageObjectMetadata metadataFromInfo(const ov::InfoView& info)
{
    StorageObjectMetadata metadata;
    metadata.size = info.size();

    const auto etag = info.etag();
    if (etag && !etag->empty())
    {
        metadata.entityTag = *etag;
    }

    const auto version = info.version();
    if (version && !version->empty())
    {
        metadata.version = *version;
    }

    // The wrapper maps an unset has_mtime_unix_nanos flag to nullopt, not epoch zero.
    static_assert(std::is_same_v<decltype(info.mtime_unix_nanos()), std::optional<std::uint64_t>>,
        "mtime extraction must preserve absent metadata");
    metadata.mtimeUnixNanos = info.mtime_unix_nanos();
    return metadata;
}

// The root's reported range-read strategy is the only input; provider kind,
// root URL and URI scheme are never consulted. Both whole-object strategies
// collapse into `Synthesized`. A value this build does not know fails closed.
StorageRangeReadMode mapRangeReadStrategy(ovstorage_range_read_strategy_t strategy)
{
    switch (strategy)
    {
        case OVSTORAGE_RANGE_READ_STRATEGY_NATIVE:
            return StorageRangeReadMode::Native;
        case OVSTORAGE_RANGE_READ_STRATEGY_CACHED_READ_THROUGH:
        case OVSTORAGE_RANGE_READ_STRATEGY_MATERIALIZE_ONLY:
            return StorageRangeReadMode::Synthesized;
        case OVSTORAGE_RANGE_READ_STRATEGY_UNSUPPORTED:
            return StorageRangeReadMode::Unavailable;
    }

    return StorageRangeReadMode::Unavailable;
}

class OvStorageStackBridge final : public StorageBridge
{
public:
    explicit OvStorageStackBridge(OvStorageBridgeOptions options)
    {
        if (!m_cancel.valid())
        {
            m_initStatus = StorageStatus::error(StorageErrorCode::BackendError, "could not create cancellation token");
            return;
        }
        // Host-provided Stack path. The host has already made composition
        // decisions, so configPath/loadDefaultConfig are ignored here. Move
        // ownership into m_layer and reset the source optional after adoption.
        if (options.layerHandle.has_value())
        {
            // An engaged optional can contain a default-constructed or
            // moved-from Stack. Refuse it before calling the C runtime.
            if (!options.layerHandle->valid())
            {
                m_initStatus = StorageStatus::error(
                    StorageErrorCode::InvalidArgument,
                    "OvStorageBridgeOptions::layerHandle is engaged but wraps an empty "
                    "ovstorage_cxx17::Stack; provide one returned by StackBuilder::build(), "
                    "Stack::build(), Stack::adopt() or Stack::retain()");
                options.layerHandle.reset();
                return;
            }

            m_layer = std::move(*options.layerHandle);
            options.layerHandle.reset();
            snapshotAddressRoots();
            m_initStatus = StorageStatus::success();
            return;
        }

        if (options.configPath.has_value() && options.loadDefaultConfig)
        {
            m_initStatus = StorageStatus::error(
                StorageErrorCode::InvalidArgument,
                "OvStorageBridgeOptions::configPath and loadDefaultConfig are mutually "
                "exclusive; provide an explicit path or select ovstorage's default-path "
                "search, not both.");
            return;
        }

        if (options.configPath.has_value() || options.loadDefaultConfig)
        {
            // StackConfig owns TOML parsing and graph composition. The
            // bridge supplies only a Registry seeded with ovstorage's
            // built-in file provider plus any explicitly trusted plugin
            // directory. Loading all matching libraries is necessarily a
            // host trust decision: dlopen executes code. Exact-allowlist
            // hosts should provide a pre-built Stack instead.
            auto registry = ov::Registry::create();
            if (!registry)
            {
                m_initStatus = setupError(registry.status(), "Registry::create failed");
                return;
            }
            m_registry.emplace(std::move(registry).value());
            if (options.pluginDirectory.has_value())
            {
                m_initStatus = loadPluginDirectory(*options.pluginDirectory, *m_registry);
                if (!m_initStatus.ok())
                {
                    return;
                }
            }

            std::optional<ov::StackConfig> config;
            if (options.configPath.has_value())
            {
                auto loaded = ov::StackConfig::from_toml_path(
                    detail::pathToUtf8(*options.configPath));
                if (!loaded)
                {
                    m_initStatus = setupError(
                        loaded.status(),
                        "StackConfig::from_toml_path failed for "
                            + detail::pathToUtf8(*options.configPath));
                    return;
                }
                config.emplace(std::move(loaded).value());
            }
            else
            {
                auto loaded = ov::StackConfig::from_default_path();
                if (!loaded)
                {
                    m_initStatus = setupError(
                        loaded.status(),
                        "StackConfig::from_default_path failed");
                    return;
                }
                auto selected = std::move(loaded).value();
                if (!selected.has_value())
                {
                    m_initStatus = StorageStatus::error(
                        StorageErrorCode::Unsupported,
                        "StackConfig::from_default_path found no ovstorage.toml in "
                        "the current directory or the XDG user configuration path.");
                    return;
                }
                config.emplace(std::move(*selected));
            }

            auto built = ov::Stack::build(*config, *m_registry);
            if (!built)
            {
                m_initStatus = setupError(
                    built.status(),
                    "StackConfig::build failed");
                return;
            }

            m_layer = std::move(built).value();
            if (!m_layer.valid())
            {
                m_initStatus = StorageStatus::error(
                    StorageErrorCode::BackendError,
                    "StackConfig::build returned a null LayerHandle");
                return;
            }
            snapshotAddressRoots();
            m_initStatus = StorageStatus::success();
            return;
        }

        // No layerHandle AND no configPath means the caller has
        // nothing for the bridge to adopt. Bridge composition is
        // ovstorage's responsibility; the resolver does not expose
        // per-backend option fields to reconstruct a Stack itself.
        // Fail fast with a message that points at the two supported
        // construction paths.
        m_initStatus = StorageStatus::error(
            StorageErrorCode::InvalidArgument,
            "OvStorageBridgeOptions needs either `layerHandle` (a pre-built "
            "`ovstorage_cxx17::Stack` from `Stack::build()`) or `configPath` "
            "(a path to an ovstorage stack configuration file). Bridge "
            "composition is ovstorage's responsibility; the resolver does not "
            "expose per-backend option fields.");
        return;
    }


    ~OvStorageStackBridge() override = default;

    void cancelPending() override { m_cancel.cancel(); }

    // Capabilities are an any-reduction over the cached
    // `RootInfoList`. Every advertised bit corresponds to at least one
    // address root claiming that verb. When the bridge has zero roots
    // (an empty `list_address_roots()` is a valid construction
    // shape), every bit is false — the honest answer.
    //
    // Note on ovstorage's `Capabilities` shape: it has no
    // `supports_stat` / `supports_read` / `supports_read_local_file`
    // fields. The struct is entirely verb-oriented on the write side,
    // with a fixed set of list/watch/copy/rename fields on the read
    // side; no "supports_stat" bit exists. Stat/read/materialize are
    // therefore treated as universal — present on any bridge that has
    // at least one address root. Range reads are not: each root reports
    // its own `range_read_strategy`, so `canReadRange` is an
    // any-reduction over those strategies and per-identifier answers come
    // from `rangeReadModeForRoute`. Per-call `Unsupported` still bubbles
    // back when a specific object/verb combination is unavailable.
    const StorageStatus& initializationStatus() const { return m_initStatus; }

    StorageCapabilities capabilities() const override
    {
        if (!m_initStatus.ok())
        {
            return {};
        }

        StorageCapabilities caps;
        const std::size_t rootCount = m_roots.size();
        if (rootCount == 0)
        {
            // Empty or failed discovery yields no aggregate capability claim.
            // It does not gate data operations on the live Stack.
            return caps;
        }

        // Read-side surface: every bridge with at least one address
        // root advertises stat/read/materialize at the bridge level.
        // Per-call refusal (e.g. backend without `read_local_file`)
        // still bubbles through as a specific `Unsupported` on the
        // individual call.
        caps.canStat = true;
        caps.canRead = true;
        caps.canMaterialize = true;

        // Range and write surface: any-reduction over the address roots.
        // If any root's `range_read_strategy` serves ranges, the bridge
        // advertises `canReadRange`. If any root claims `supports_write`,
        // the bridge advertises `canWrite`; same for
        // `supports_no_overwrite_write` and `supports_if_match_write`. The
        // per-identifier answers come from `rangeReadModeForRoute`,
        // `canWriteRoute`, `canWriteIfMatchRoute` and
        // `canWriteNoOverwriteRoute` below.
        for (std::size_t i = 0; i < rootCount; ++i)
        {
            // `RootInfoList::at` returns a borrowed pointer into
            // the underlying C list. Read fields through the raw C
            // struct directly — do NOT wrap in `RootInfo` (its
            // destructor would try to `ovstorage_destroy_root_info`
            // the borrowed handle, double-freeing the list-owned
            // entry).
            const ovstorage_root_info_t* raw = m_roots.at(i);
            if (raw == nullptr)
            {
                continue;
            }
            if (mapRangeReadStrategy(raw->range_read_strategy) != StorageRangeReadMode::Unavailable)
            {
                caps.canReadRange = true;
            }
            const auto& rawCaps = raw->capabilities;
            if (rawCaps.supports_write)
            {
                caps.canWrite = true;
            }
            if (rawCaps.supports_no_overwrite_write)
            {
                caps.canWriteNoOverwrite = true;
            }
            if (rawCaps.supports_if_match_write)
            {
                caps.canWriteIfMatch = true;
            }
        }
        return caps;
    }

    // Route-aware write capability from ovstorage's authoritative canonical
    // router. Discovery snapshots are not valid per-request route tables.
    bool canWriteRoute(std::string_view identifier) const override
    {
        if (!m_initStatus.ok())
        {
            return false;
        }
        auto routed = m_layer.root_info_for(std::string(identifier), &m_cancel);
        if (!routed)
        {
            return false;
        }
        return routed.value().capabilities().supports_write;
    }

    bool canWriteIfMatchRoute(std::string_view identifier) const override
    {
        if (!m_initStatus.ok())
        {
            return false;
        }
        auto routed = m_layer.root_info_for(std::string(identifier), &m_cancel);
        return routed &&
            routed.value().capabilities().supports_if_match_write;
    }

    bool canWriteNoOverwriteRoute(std::string_view identifier) const override
    {
        if (!m_initStatus.ok())
        {
            return false;
        }
        auto routed = m_layer.root_info_for(std::string(identifier), &m_cancel);
        return routed &&
            routed.value().capabilities().supports_no_overwrite_write;
    }

    StorageRangeReadMode rangeReadModeForRoute(std::string_view identifier) const override
    {
        if (!m_initStatus.ok())
        {
            return StorageRangeReadMode::Unavailable;
        }
        StorageRangeReadMode mode;
        lookupRangeReadMode(identifier, mode);
        return mode;
    }

    bool routesIdentifier(std::string_view identifier) const override
    {
        if (!m_initStatus.ok())
        {
            return false;
        }
        return static_cast<bool>(m_layer.root_info_for(std::string(identifier), &m_cancel));
    }

    // A fresh `list_address_roots()` on every call, so a root the host added
    // to or removed from the running stack shows. The aggregate-capability
    // snapshot (`m_roots`) is not touched.
    StorageAddressRootsResult listAddressRoots() const override
    {
        if (!m_initStatus.ok())
        {
            return { m_initStatus, {} };
        }
        auto listed = m_layer.list_address_roots(&m_cancel);
        if (!listed)
        {
            // A listing failure is never evidence about a USD object.
            return { setupError(listed.status(), "list_address_roots failed"), {} };
        }
        const ov::RootInfoList& list = listed.value();
        StorageAddressRootsResult result;
        result.roots.reserve(list.size());
        for (std::size_t i = 0; i < list.size(); ++i)
        {
            // Borrowed from the list: read the C struct, never wrap it.
            const ovstorage_root_info_t* raw = list.at(i);
            if (raw != nullptr && raw->root != nullptr)
            {
                result.roots.emplace_back(raw->root);
            }
        }
        return result;
    }

    std::optional<std::string> resolveOwningTargetForIdentifier(
        std::string_view identifier) const override
    {
        if (!m_initStatus.ok())
        {
            return std::nullopt;
        }
        auto routed = m_layer.root_info_for(std::string(identifier), &m_cancel);
        if (!routed)
        {
            return std::nullopt;
        }
        return routed.value().owning_target();
    }

    // Each stat requests the fields its caller reads. The stack can answer
    // from any source that holds those fields, including a directory listing.
    StorageStatResult stat(std::string_view identifier) override
    {
        return statFields(identifier, StorageStatFields::Metadata);
    }

    StorageStatResult statExistence(std::string_view identifier) override
    {
        return statFields(identifier, StorageStatFields::None);
    }

    StorageStatResult statFields(std::string_view identifier, StorageStatFields fields) override
    {
        ov::StatOptions options;
        options.fields = toInfoFields(fields);
        return statWith(identifier, options);
    }

    StorageReadResult read(const StorageReadRequest& request) override
    {
        if (!m_initStatus.ok())
        {
            return { m_initStatus, {}, std::nullopt };
        }

        // Honor StorageReadRequest offset+length as an
        // ovstorage_read_options_t range. length is exclusive at the
        // resolver interface; ovstorage's range is inclusive on both
        // ends, so the wrapper conversion is `end_inclusive = start +
        // length - 1`. A zero-length range is treated as "no bytes
        // wanted" and returns an InvalidArgument error rather than a
        // full-object read — the caller should just skip the read in
        // that case.
        if (request.isRange())
        {
            if (!request.length.has_value() || *request.length == 0)
            {
                return {
                    StorageStatus::error(
                        StorageErrorCode::InvalidArgument,
                        "range read requires a non-zero length"),
                    {},
                    std::nullopt
                };
            }

            // Guard the inclusive end against unsigned overflow before it
            // reaches the C ABI. A caller passing offset=UINT64_MAX or
            // length=UINT64_MAX would otherwise wrap around into a valid-
            // looking but nonsensical range.
            const std::uint64_t length = *request.length;
            constexpr std::uint64_t kMax = std::numeric_limits<std::uint64_t>::max();
            if (length - 1 > kMax - request.offset)
            {
                return {
                    StorageStatus::error(
                        StorageErrorCode::InvalidArgument,
                        "range read offset + length overflows uint64"),
                    {},
                    std::nullopt
                };
            }

            // Refuse ranges on a route that advertises none, so the
            // reported mode and the dispatched behavior agree. A failed
            // route lookup surfaces ovstorage's own error, as a whole-object
            // read of the same identifier would.
            StorageRangeReadMode routeMode;
            auto status = lookupRangeReadMode(request.identifier, routeMode);
            if (!status.ok())
            {
                return { std::move(status), {}, std::nullopt };
            }
            if (routeMode == StorageRangeReadMode::Unavailable)
            {
                return {
                    StorageStatus::error(
                        StorageErrorCode::Unsupported,
                        "range reads are not supported by the route for this identifier"),
                    {},
                    std::nullopt
                };
            }

            ov::ReadOptions options;
            options.range_start = request.offset;
            options.range_end_inclusive = request.offset + length - 1;

            auto rangeResult = m_layer.read_bytes(request.identifier, options, &m_cancel);
            if (!rangeResult)
            {
                return { storageError(rangeResult.status()), {}, std::nullopt };
            }

            auto& value = rangeResult.value();
            auto bytes = value.to_vector();

            auto metadata = metadataFromInfo(value.info());
            metadata.rangeReadMode = routeMode;
            metadata.supportsRangeRead = true;
            return { StorageStatus::success(), std::move(bytes), std::move(metadata) };
        }

        auto result = m_layer.read_bytes(request.identifier, ov::ReadOptions{}, &m_cancel);
        if (!result)
        {
            return { storageError(result.status()), {}, std::nullopt };
        }

        auto& value = result.value();
        auto metadata = metadataFromInfo(value.info());
        auto status = applyRouteRangeRead(metadata, request.identifier);
        if (!status.ok())
        {
            return { std::move(status), {}, std::nullopt };
        }
        return { StorageStatus::success(), value.to_vector(), std::move(metadata) };
    }

    // Concrete-bridge lease holders. Two variants because ovstorage
    // itself has two shapes for a local materialized file:
    //
    //   - `OvstorageLocalLease` wraps a `ov::LocalDelegate` —
    //     the delegate is the ovstorage runtime's own lease; dropping
    //     it asks the storage to GC the underlying file per its own
    //     policy. Used for backends whose Layer implements
    //     `read_local_file` (for example, the `file` layer).
    //
    //   - `TempFileLease` wraps a bridge-owned temp path — no
    //     ovstorage lease, so the bridge unlinks the file itself on
    //     drop. Used as a fallback for backends whose Layer does not
    //     implement `read_local_file` (including the shipped HTTP
    //     plugin; some S3 configurations). The resolver does not own
    //     an on-disk cache; the bridge does. The resolver's public
    //     header sees only the type-erased `LocalLeaseHandle`, so
    //     keeping this variant local to the concrete bridge preserves
    //     the "no ovstorage type in public headers" invariant while
    //     still handling the backends whose storage does not GC on
    //     our behalf.
    class OvstorageLocalLease final : public LocalLeaseHandle
    {
    public:
        explicit OvstorageLocalLease(ov::LocalDelegate delegate)
            : m_delegate(std::move(delegate))
        {
        }

    private:
        ov::LocalDelegate m_delegate;
    };

    class TempFileLease final : public LocalLeaseHandle
    {
    public:
        explicit TempFileLease(std::unique_ptr<detail::TemporaryFile> file)
            : m_file(std::move(file))
        {
        }

    private:
        std::unique_ptr<detail::TemporaryFile> m_file;
    };

    StorageMaterializeResult materialize(std::string_view identifier) override
    {
        if (!m_initStatus.ok())
        {
            return { m_initStatus, {}, nullptr, std::nullopt };
        }

        // Prefer the ovstorage runtime's own lease. For backends
        // whose Layer implements `read_local_file` (for example, the `file`
        // layer) this hands the resolver a
        // `ov::LocalDelegate` — the ovstorage runtime is
        // authoritative for both the placement and the GC of the
        // local file.
        auto localResult = m_layer.read_local_file(std::string(identifier), ov::ReadOptions{}, &m_cancel);
        if (localResult)
        {
            std::string path = localResult.value().path();
            auto metadata = metadataFromInfo(localResult.value().info());
            auto status = applyRouteRangeRead(metadata, identifier);
            if (!status.ok())
            {
                return { std::move(status), {}, nullptr, std::nullopt };
            }
            auto lease = std::make_unique<OvstorageLocalLease>(std::move(localResult).value());
            return {
                StorageStatus::success(),
                std::move(path),
                std::move(lease),
                std::move(metadata)
            };
        }

        // Fallback for backends whose Layer does not implement
        // `read_local_file` — notably the shipped HTTP plugin, whose
        // Capabilities do not include local-materialization. Read the
        // bytes and materialize into a bridge-owned temp file whose
        // `TempFileLease` unlinks on drop. The resolver still sees
        // only `LocalLeaseHandle`; the bridge owns the placement +
        // cleanup. The resolver holds a lease, not a cache — the
        // bridge remains the single source of truth for the on-disk
        // bytes; this branch just covers backends whose storage does
        // not GC on the resolver's behalf.
        //
        // Only fall back when the failure looks like "backend can't
        // do this" rather than "backend refused to serve this
        // object" — otherwise a genuine NotFound would silently be
        // re-attempted through `read()`. The C++ wrapper maps
        // `NoRoute`/`Unsupported` to `StorageErrorCode::Unsupported`
        // which is exactly the "can't do this" signal.
        const StorageStatus localStatus = storageError(localResult.status());
        if (localStatus.code != StorageErrorCode::Unsupported)
        {
            return { localStatus, {}, nullptr, std::nullopt };
        }

        auto readResult = read(StorageReadRequest::all(std::string(identifier)));
        if (!readResult.status.ok())
        {
            return { readResult.status, {}, nullptr, std::move(readResult.metadata) };
        }

        // Keep ownership from exclusive creation through the returned lease.
        // A suffix is retained for OpenUSD's package/file-format dispatch.
        std::error_code error;
        const auto temporaryDirectory = std::filesystem::temp_directory_path(error);
        auto file = error ? nullptr : detail::TemporaryFile::create(
            temporaryDirectory, identifierExtension(identifier), error);
        if (!file)
        {
            return {
                StorageStatus::error(StorageErrorCode::BackendError,
                    "bridge could not create temp lease file: " + error.message()),
                {}, nullptr, std::move(readResult.metadata)
            };
        }

        bool writeOk = true;
        if (!readResult.bytes.empty())
        {
            const auto written = std::fwrite(
                readResult.bytes.data(), 1, readResult.bytes.size(), file->stream());
            if (written != readResult.bytes.size())
            {
                writeOk = false;
            }
        }
        if (!file->close())
        {
            writeOk = false;
        }
        if (!writeOk)
        {
            return {
                StorageStatus::error(
                    StorageErrorCode::BackendError,
                    "bridge could not write temp lease bytes"),
                {},
                nullptr,
                std::move(readResult.metadata)
            };
        }

        std::string pathString = detail::pathToUtf8(file->path());
        return {
            StorageStatus::success(),
            std::move(pathString),
            std::make_unique<TempFileLease>(std::move(file)),
            std::move(readResult.metadata)
        };
    }

    StorageWriteResult write(const StorageWriteRequest& request) override
    {
        if (!m_initStatus.ok())
        {
            return { m_initStatus, std::nullopt };
        }

        // Build ovstorage `WriteOptions` from the resolver-side
        // precondition. `no_overwrite` and `if_match_etag` are
        // alternative spellings of a destination precondition; the
        // ovstorage C ABI refuses setting both, so we mirror the
        // mutual exclusion here.

        ov::WriteOptions options;
        switch (request.precondition.kind)
        {
            case StorageWritePrecondition::Kind::Overwrite:
                break;
            case StorageWritePrecondition::Kind::Fail:
                options.no_overwrite = true;
                break;
            case StorageWritePrecondition::Kind::MatchEtag:
                if (request.precondition.etag.empty())
                {
                    // ovstorage refuses empty etags. Turn our own
                    // empty-etag mistake into a clean InvalidArgument
                    // rather than letting it hit the wire.
                    return {
                        StorageStatus::error(
                            StorageErrorCode::InvalidArgument,
                            "MatchEtag precondition requires a non-empty etag"),
                        std::nullopt
                    };
                }
                options.if_match_etag = request.precondition.etag;
                break;
        }

        // Empty, absent, embedded-NUL or invalid UTF-8 text is dropped. The
        // wrapper would reject malformed text before writing the object.
        if (request.message && detail::isValidWriteMessage(*request.message))
        {
            options.checkpoint_message = *request.message;
        }

        auto result = m_layer.write(
            request.identifier, request.bytes.data(), request.bytes.size(), options, &m_cancel);
        if (!result)
        {
            return { storageError(result.status()), std::nullopt };
        }

        return { StorageStatus::success(), metadataFromInfo(result.value()) };
    }

    StorageWriteAccessResult checkWriteAccess(std::string_view identifier) override
    {
        if (!m_initStatus.ok())
        {
            return StorageWriteAccessResult::error(m_initStatus);
        }
        auto routed = m_layer.root_info_for(std::string(identifier), &m_cancel);
        if (!routed)
        {
            return StorageWriteAccessResult::error(storageError(routed.status()));
        }
        const auto& caps = routed.value().capabilities();
        const std::string root = routed.value().root();
        if (!caps.supports_access_check && !caps.populates_effective_permissions_on_stat)
        {
            return StorageWriteAccessResult::unreported();
        }

        // canWriteRoute remains the route-capability gate; this answers the
        // address. Each call makes one uncached, bounded, nearest-parent chain.
        std::string address(identifier);
        for (std::size_t level = 0; level <= kMaxWriteAccessParentLevels; ++level)
        {
            ov::Status status;
            if (caps.supports_access_check)
            {
                ovstorage_access_ops_t ops{};
                ops.write = true;
                auto result = m_layer.check_access(address, ops, &m_cancel);
                if (result)
                {
                    const auto& decision = result.value();
                    if (decision.allowed())
                    {
                        return StorageWriteAccessResult::allowed();
                    }
                    auto reason = decision.reason().value_or("");
                    if (reason.empty())
                    {
                        reason = "backend denied write access for this address";
                    }
                    return StorageWriteAccessResult::denied(address, std::move(reason));
                }
                status = result.status();
            }
            else
            {
                ov::StatOptions options;
                options.fields = ov::InfoFields::permissions;
                auto result = m_layer.stat(address, options, &m_cancel);
                if (result)
                {
                    const auto permissions = result.value().effective_permissions();
                    if (!permissions)
                    {
                        return StorageWriteAccessResult::unreported();
                    }
                    if (permissions->write)
                    {
                        return StorageWriteAccessResult::allowed();
                    }
                    return StorageWriteAccessResult::denied(
                        address, "backend reports no write permission for this address");
                }
                status = result.status();
            }
            if (detail::mapOvstorageError(status) != StorageErrorCode::NotFound)
            {
                return StorageWriteAccessResult::error(storageError(status));
            }
            auto parent = detail::parentWriteAccessPrefix(address);
            if (!parent || level == kMaxWriteAccessParentLevels)
            {
                return StorageWriteAccessResult::unreported();
            }
            // Input spelling is not a containment test: ovstorage accepts
            // aliases, percent escapes and provider-specific equivalent URIs.
            // Only probe a parent if the authoritative router assigns it to
            // the same root and owning target as the original address.
            auto parentRoute = m_layer.root_info_for(*parent, &m_cancel);
            if (!parentRoute)
            {
                return StorageWriteAccessResult::error(storageError(parentRoute.status()));
            }
            if (parentRoute.value().root() != root
                || parentRoute.value().owning_target() != routed.value().owning_target())
            {
                return StorageWriteAccessResult::unreported();
            }
            address = std::move(*parent);
        }
        return StorageWriteAccessResult::unreported();
    }

private:
    StorageStatus lookupRangeReadMode(std::string_view identifier, StorageRangeReadMode& mode) const
    {
        auto routed = m_layer.root_info_for(std::string(identifier), &m_cancel);
        if (!routed)
        {
            mode = StorageRangeReadMode::Unavailable;
            return storageError(routed.status());
        }
        mode = mapRangeReadStrategy(routed.value().range_read_strategy());
        return StorageStatus::success();
    }

    // Per-result range metadata comes from the route of the identifier the
    // operation addressed, never from the operation's outcome: a successful
    // whole-object read says nothing about whether a window would be served.
    StorageStatus applyRouteRangeRead(StorageObjectMetadata& metadata, std::string_view identifier) const
    {
        auto status = lookupRangeReadMode(identifier, metadata.rangeReadMode);
        metadata.supportsRangeRead = metadata.rangeReadMode != StorageRangeReadMode::Unavailable;
        // Range capability is advisory, but cancellation ends the operation.
        return status.code == StorageErrorCode::Cancelled ? status : StorageStatus::success();
    }

    StorageStatResult statWith(std::string_view identifier, const ov::StatOptions& options)
    {
        if (!m_initStatus.ok())
        {
            return { m_initStatus, std::nullopt };
        }

        auto result = m_layer.stat(std::string(identifier), options, &m_cancel);
        if (!result)
        {
            return { storageError(result.status()), std::nullopt };
        }

        auto metadata = metadataFromInfo(result.value());
        auto status = applyRouteRangeRead(metadata, identifier);
        if (!status.ok())
        {
            return { std::move(status), std::nullopt };
        }
        return { StorageStatus::success(), std::move(metadata) };
    }

    StorageStatus loadPluginDirectory(
        const std::filesystem::path& directory,
        ov::Registry& registry)
    {
        std::error_code ec;
        if (!std::filesystem::is_directory(directory, ec) || ec)
        {
            const std::string detail = ec ? ": " + ec.message() : std::string();
            return StorageStatus::error(
                StorageErrorCode::InvalidArgument,
                "ovstorage plugin directory is not a readable directory: "
                    + detail::pathToUtf8(directory) + detail);
        }

        std::vector<std::filesystem::path> paths;
        std::filesystem::directory_iterator iterator(directory, ec);
        const std::filesystem::directory_iterator end;
        while (!ec && iterator != end)
        {
            const auto& entry = *iterator;
            if (!detail::isProviderPluginLibrary(entry.path()))
            {
                iterator.increment(ec);
                continue;
            }

            std::error_code statusError;
            const bool regularFile = entry.is_regular_file(statusError);
            if (statusError)
            {
                return StorageStatus::error(
                    StorageErrorCode::InvalidArgument,
                    "failed to inspect ovstorage plugin directory entry "
                        + detail::pathToUtf8(entry.path()) + ": " + statusError.message());
            }
            if (regularFile)
            {
                paths.push_back(entry.path());
            }
            iterator.increment(ec);
        }
        if (ec)
        {
            return StorageStatus::error(
                StorageErrorCode::InvalidArgument,
                "failed to enumerate ovstorage plugin directory "
                    + detail::pathToUtf8(directory) + ": " + ec.message());
        }
        std::sort(paths.begin(), paths.end());
        if (paths.empty())
        {
            return StorageStatus::error(
                StorageErrorCode::InvalidArgument,
                "ovstorage plugin directory contains no native provider libraries: "
                    + detail::pathToUtf8(directory));
        }

        for (const auto& path : paths)
        {
            const auto status = registry.load_plugin(detail::pathToUtf8(path));
            if (!status.ok())
            {
                return setupError(
                    status,
                    "Registry::load_plugin failed for " + detail::pathToUtf8(path));
            }
        }
        return StorageStatus::success();
    }

    // Snapshot address roots once for aggregate advisory capabilities only.
    // Operational routing and per-address queries never consume this cache.
    //
    // Thread-safety: `RootInfoList::size()` / `at()` are const
    // read-only accessors over an owned C list; concurrent reads are
    // safe. Aggregate capability callers are const on the bridge object
    // from a data-race perspective — the underlying ovstorage layer
    // is the mutating actor, and it manages its own synchronization.
    // The snapshot itself is populated exactly once during
    // construction (which happens before the bridge is handed out)
    // and never mutated afterward.
    void snapshotAddressRoots()
    {
        // Discovery is fallible. On failure, aggregate capabilities are all
        // false, but data operations and per-address route queries still run
        // against the live Stack.
        auto result = m_layer.list_address_roots(&m_cancel);
        if (result)
        {
            m_roots = std::move(result).value();
        }
    }

    // The config path retains its Registry, which owns loaded plugins.
    // Stacks keep factory clones themselves; declaring the Registry first
    // additionally ensures it outlives both the Stack and the root snapshot.
    // The host-provided Stack path has no bridge-owned Registry.
    std::optional<ov::Registry> m_registry;
    // One token for the bridge's lifetime, never reset. ovstorage completes pending
    // and later operations with Cancelled, including calls admitted before close()
    // that reach the stack after cancellation.
    ov::CancelToken m_cancel;
    ov::Stack m_layer;
    // Cached address-root snapshot. See `snapshotAddressRoots()`
    // above. Move-only; owned outright.
    ov::RootInfoList m_roots;
    StorageStatus m_initStatus = StorageStatus::error(StorageErrorCode::Unavailable, "ovstorage bridge not initialized");
};

} // namespace

std::unique_ptr<StorageBridge> createOvStorageBridge(OvStorageBridgeOptions options)
{
    StorageStatus ignored;
    return createOvStorageBridge(std::move(options), ignored);
}

std::unique_ptr<StorageBridge> createOvStorageBridge(
    OvStorageBridgeOptions options, StorageStatus& initializationStatus)
{
    // Direct bridge construction also needs a wait scope. Use the exported
    // core factory entry so its hook covers Stack::build and the root snapshot,
    // even when no ResolverStorage construction scope surrounds this call.
    // BlockingWaitScope itself is private to the core DSO.
    auto shared = std::make_shared<OvStorageBridgeOptions>(std::move(options));
    ResolverOptions factoryOptions;
    factoryOptions.storageBridgeFactory = [shared, &initializationStatus]() -> std::unique_ptr<StorageBridge> {
        auto bridge = std::make_unique<OvStorageStackBridge>(std::move(*shared));
        initializationStatus = bridge->initializationStatus();
        return bridge;
    };
    return createStorageBridge(factoryOptions); // Invokes the factory synchronously.
}

StorageBridgeFactory ovStorageBridgeFactory(OvStorageBridgeOptions options)
{
    // `OvStorageBridgeOptions` carries a move-only
    // `ovstorage_cxx17::Stack` inside `std::optional<Stack>`
    // on SDK-on builds. `std::optional<move-only>` is itself
    // non-copyable, so the struct is non-copyable unconditionally
    // when the SDK macro exposes the field — regardless of whether
    // `layerHandle` happens to be engaged. `StorageBridgeFactory` is
    // `std::function`, whose closure must be CopyConstructible; wrap
    // the options in a `shared_ptr` so the lambda closure copies only
    // the shared pointer.
    //
    // The closure is **explicitly single-shot**.
    // `createResolverStorage` invokes the factory exactly once per
    // bridge (see `src/configuration.cpp:126`), so the single-shot
    // contract just formalizes what's already true. A hypothetical
    // second call would find the `Stack` inside `layerHandle`
    // already moved-out (engaged-but-null), which the constructor now
    // rejects with `InvalidArgument`; even so, it is clearer for
    // callers to see an `Unavailable` bridge with a dedicated
    // single-shot message than to see the engaged-null rejection
    // surface as an init failure. Callers who explicitly want
    // a re-usable factory must either build one without `layerHandle`
    // or wrap this factory in a function that composes a fresh
    // `Stack` on each call.
    struct SharedState
    {
        OvStorageBridgeOptions options;
        std::atomic<bool> consumed{ false };
    };
    auto shared = std::make_shared<SharedState>();
    shared->options = std::move(options);
    return [shared]() -> std::unique_ptr<StorageBridge> {
        const bool alreadyConsumed = shared->consumed.exchange(true);
        if (alreadyConsumed)
        {
            return std::make_unique<UnavailableStorageBridge>(
                "ovStorageBridgeFactory was invoked more than once; "
                "LayerHandle-adopting factories are single-shot. Build a new "
                "factory (with a freshly-composed LayerHandle) per invocation "
                "if you need repeat construction.");
        }
        return createOvStorageBridge(std::move(shared->options));
    };
}

} // namespace ovstorage::usd_resolver
