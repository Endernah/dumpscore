// SPDX-License-Identifier: MIT
#include "dumpscore/snapshot.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <optional>

#include <nlohmann/json.hpp>

#include "dumpscore/minidump.h"

namespace dumpscore {
namespace fs = std::filesystem;
using nlohmann::json;

namespace {

// Largest target image we are willing to assemble, to bound memory use from a
// hostile manifest claiming an absurd image_size. 256 MiB is generous for any
// real user-mode module.
constexpr uint64_t kMaxAssembledImage = 256ull * 1024 * 1024;

std::optional<uint64_t> parse_u64_auto(const std::string& s) {
    std::string t;
    t.reserve(s.size());
    for (char c : s) {
        if (!std::isspace(static_cast<unsigned char>(c))) {
            t.push_back(c);
        }
    }
    if (t.empty()) {
        return std::nullopt;
    }
    int base = 10;
    if (t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
        base = 16;
    }
    errno = 0;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(t.c_str(), &end, base);
    if (errno != 0 || end == t.c_str() || *end != '\0') {
        return std::nullopt;
    }
    return static_cast<uint64_t>(v);
}

std::string json_str(const json& j, const char* key, std::string def = "") {
    if (!j.is_object() || !j.contains(key)) {
        return def;
    }
    const json& v = j[key];
    return v.is_string() ? v.get<std::string>() : def;
}

uint64_t json_u64(const json& j, const char* key, uint64_t def = 0) {
    if (!j.is_object() || !j.contains(key)) {
        return def;
    }
    const json& v = j[key];
    if (v.is_number_unsigned()) {
        return v.get<uint64_t>();
    }
    if (v.is_number_integer()) {
        const int64_t x = v.get<int64_t>();
        return x < 0 ? def : static_cast<uint64_t>(x);
    }
    if (v.is_string()) {
        return parse_u64_auto(v.get<std::string>()).value_or(def);
    }
    return def;
}

bool json_bool(const json& j, const char* key, bool def = false) {
    if (!j.is_object() || !j.contains(key)) {
        return def;
    }
    const json& v = j[key];
    return v.is_boolean() ? v.get<bool>() : def;
}

// Extract the leading integer of a "MAJOR.MINOR" version string, or -1.
int parse_major_version(const std::string& version) {
    const auto dot = version.find('.');
    const std::string head = version.substr(0, dot == std::string::npos ? version.size() : dot);
    const auto lead = parse_u64_auto(head);
    return lead ? static_cast<int>(*lead) : -1;
}

std::optional<std::vector<uint8_t>> read_file_bytes(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) {
        return std::nullopt;
    }
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

// Reject path traversal: the manifest is untrusted, so a region "file" must
// resolve to a path inside the snapshot directory.
bool is_within(const fs::path& base, const fs::path& candidate) {
    const fs::path b = base.lexically_normal();
    const fs::path c = candidate.lexically_normal();
    auto bi = b.begin();
    auto ci = c.begin();
    for (; bi != b.end(); ++bi, ++ci) {
        if (ci == c.end() || *ci != *bi) {
            return false;
        }
    }
    return true;
}

} // namespace

Protect parse_protect(const std::string& s) {
    Protect p;
    p.raw = s;
    for (char c : s) {
        switch (std::tolower(static_cast<unsigned char>(c))) {
        case 'r':
            p.read = true;
            break;
        case 'w':
            p.write = true;
            break;
        case 'x':
            p.execute = true;
            break;
        default:
            break;
        }
    }
    return p;
}

RegionType parse_region_type(const std::string& s) {
    if (s == "image") {
        return RegionType::Image;
    }
    if (s == "private") {
        return RegionType::Private;
    }
    if (s == "mapped") {
        return RegionType::Mapped;
    }
    return RegionType::Unknown;
}

const char* region_type_name(RegionType t) {
    switch (t) {
    case RegionType::Image:
        return "image";
    case RegionType::Private:
        return "private";
    case RegionType::Mapped:
        return "mapped";
    case RegionType::Unknown:
        return "unknown";
    }
    return "unknown";
}

std::vector<uint8_t> Snapshot::assemble_target_image() const {
    const uint64_t base = target.image_base;
    uint64_t max_end = 0;
    bool any = false;
    for (const Region& r : regions) {
        if (r.type != RegionType::Image || r.base < base) {
            continue;
        }
        const uint64_t off = r.base - base;
        if (off > kMaxAssembledImage) {
            continue;
        }
        max_end = std::max(max_end, off + std::min<uint64_t>(r.size, kMaxAssembledImage));
        any = true;
    }
    if (!any) {
        return {};
    }

    uint64_t total = max_end;
    if (target.image_size != 0 && target.image_size >= max_end) {
        total = target.image_size;
    }
    total = std::min(total, kMaxAssembledImage);
    if (total == 0) {
        return {};
    }

    std::vector<uint8_t> image(static_cast<size_t>(total), 0);
    for (const Region& r : regions) {
        if (r.type != RegionType::Image || r.base < base) {
            continue;
        }
        const uint64_t off = r.base - base;
        if (off >= image.size()) {
            continue;
        }
        const size_t avail = image.size() - static_cast<size_t>(off);
        const size_t n = std::min<size_t>(r.data.size(), avail);
        std::memcpy(image.data() + off, r.data.data(), n);
    }
    return image;
}

const ModuleInfo* Snapshot::module_at(uint64_t addr) const {
    for (const ModuleInfo& m : modules) {
        if (m.contains(addr)) {
            return &m;
        }
    }
    return nullptr;
}

Result<Snapshot> load_snapshot(const fs::path& dir) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) {
        return Result<Snapshot>::fail(Status::IoError,
                                      "snapshot path is not a directory: " + dir.string());
    }

    const fs::path manifest_path = dir / "manifest.json";
    if (!fs::exists(manifest_path, ec)) {
        // Fallback: a bare minidump directory.
        for (const auto& entry : fs::directory_iterator(dir, ec)) {
            if (entry.path().extension() == ".dmp") {
                return load_minidump(entry.path());
            }
        }
        return Result<Snapshot>::fail(Status::IoError,
                                      "no manifest.json and no .dmp found in " + dir.string());
    }

    const auto text = read_file_bytes(manifest_path);
    if (!text) {
        return Result<Snapshot>::fail(Status::IoError, "cannot read " + manifest_path.string());
    }

    const json j = json::parse(text->begin(), text->end(), nullptr, /*allow_exceptions=*/false);
    if (j.is_discarded() || !j.is_object()) {
        return Result<Snapshot>::fail(Status::ParseError,
                                      "manifest.json is not a valid JSON object");
    }

    Snapshot snap;
    snap.format_version = json_str(j, "format_version", "0");
    const int major_version = parse_major_version(snap.format_version);
    if (major_version != kSnapshotMajorVersion) {
        return Result<Snapshot>::fail(Status::Unsupported,
                                      "unsupported snapshot format_version '" +
                                          snap.format_version + "' (expected major " +
                                          std::to_string(kSnapshotMajorVersion) + ")");
    }

    snap.created_utc = json_str(j, "created_utc");
    snap.acquirer = json_str(j, "acquirer");

    if (j.contains("target") && j["target"].is_object()) {
        const json& t = j["target"];
        snap.target.module_name = json_str(t, "module_name");
        snap.target.module_path = json_str(t, "module_path");
        snap.target.image_base = json_u64(t, "image_base");
        snap.target.image_size = json_u64(t, "image_size");
        snap.target.suspended = json_bool(t, "suspended");
        snap.target.captured_before_entry = json_bool(t, "captured_before_entry");
    }

    if (j.contains("modules") && j["modules"].is_array()) {
        for (const json& m : j["modules"]) {
            if (!m.is_object()) {
                continue;
            }
            ModuleInfo mod;
            mod.name = json_str(m, "name");
            mod.path = json_str(m, "path");
            mod.base = json_u64(m, "base");
            mod.size = json_u64(m, "size");
            if (m.contains("exports") && m["exports"].is_array()) {
                for (const json& e : m["exports"]) {
                    if (!e.is_object()) {
                        continue;
                    }
                    ExportEntry ex;
                    ex.name = json_str(e, "name");
                    ex.rva = json_u64(e, "rva");
                    mod.exports.push_back(std::move(ex));
                }
            }
            snap.modules.push_back(std::move(mod));
        }
    }

    if (j.contains("regions") && j["regions"].is_array()) {
        for (const json& r : j["regions"]) {
            if (!r.is_object()) {
                continue;
            }
            Region region;
            region.base = json_u64(r, "base");
            region.size = json_u64(r, "size");
            region.protect = parse_protect(json_str(r, "protect"));
            region.state = json_str(r, "state", "commit");
            region.type = parse_region_type(json_str(r, "type", "private"));
            region.file = json_str(r, "file");

            if (!region.file.empty()) {
                const fs::path rel(region.file);
                const fs::path full = (dir / rel).lexically_normal();
                if (rel.is_absolute() || !is_within(dir, full)) {
                    return Result<Snapshot>::fail(Status::ParseError,
                                                  "region file path escapes snapshot directory: " +
                                                      region.file);
                }
                if (const auto bytes = read_file_bytes(full)) {
                    region.data = std::move(*bytes);
                }
                // A missing/short backing file is tolerated: the region keeps its
                // declared size but carries only the bytes that were captured.
            }
            snap.regions.push_back(std::move(region));
        }
    }

    return snap;
}

} // namespace dumpscore
