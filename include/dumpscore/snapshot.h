// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_SNAPSHOT_H
#define DUMPSCORE_SNAPSHOT_H

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "dumpscore/result.h"
#include "dumpscore/span.h"

namespace dumpscore {

/// Snapshot format major version understood by this build. A manifest declaring
/// a different major version is rejected (see docs/SNAPSHOT.md).
constexpr int kSnapshotMajorVersion = 1;

struct ExportEntry {
    std::string name;
    uint64_t rva = 0;
};

struct ModuleInfo {
    std::string name;
    std::string path;
    uint64_t base = 0;
    uint64_t size = 0;
    std::vector<ExportEntry> exports;

    bool contains(uint64_t addr) const {
        return size != 0 && addr >= base && addr - base < size;
    }
};

/// Memory protection parsed from the manifest "protect" string, e.g. "rx".
struct Protect {
    bool read = false;
    bool write = false;
    bool execute = false;
    std::string raw;
};

Protect parse_protect(const std::string& s);

enum class RegionType { Image, Private, Mapped, Unknown };

RegionType parse_region_type(const std::string& s);
const char* region_type_name(RegionType t);

struct Region {
    uint64_t base = 0;
    uint64_t size = 0;
    Protect protect;
    std::string state;
    RegionType type = RegionType::Unknown;
    std::string file; // snapshot-relative path to the backing bytes
    std::vector<uint8_t> data;

    bool executable() const {
        return protect.execute;
    }
    bool writable() const {
        return protect.write;
    }
    ByteView view() const {
        return ByteView(data);
    }
    bool contains(uint64_t addr) const {
        return size != 0 && addr >= base && addr - base < size;
    }
};

struct TargetInfo {
    std::string module_name;
    std::string module_path;
    uint64_t image_base = 0;
    uint64_t image_size = 0;
    bool suspended = false;
    bool captured_before_entry = false;
};

/// The parsed, fully in-memory representation of a captured process snapshot.
/// This is the only thing `analyze` depends on; it knows nothing about Windows.
struct Snapshot {
    std::string format_version;
    std::string created_utc;
    std::string acquirer;
    TargetInfo target;
    std::vector<ModuleInfo> modules;
    std::vector<Region> regions;

    /// Assemble a contiguous image of the target module from its image-type
    /// regions, placed at virtual offsets relative to target.image_base. Gaps
    /// are zero-filled. Sized to target.image_size when that looks sane, else to
    /// the span of the image regions. Empty vector if no image regions exist.
    std::vector<uint8_t> assemble_target_image() const;

    /// The module whose [base, base+size) range contains addr, or nullptr.
    const ModuleInfo* module_at(uint64_t addr) const;
};

/// Load a snapshot directory.
///   - Primary path: manifest.json + regions/<hex>.bin.
///   - Fallback: a directory with no manifest.json but a minidump (*.dmp) is
///     parsed by the portable minidump reader.
/// Rejects unknown major format versions. Never throws.
Result<Snapshot> load_snapshot(const std::filesystem::path& dir);

} // namespace dumpscore

#endif // DUMPSCORE_SNAPSHOT_H
