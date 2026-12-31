// SPDX-License-Identifier: MIT
#include "dumpscore/minidump.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <optional>

namespace dumpscore {
namespace fs = std::filesystem;
namespace {

// Offsets and stream identifiers are documented in RE/minidump-format.md.
constexpr uint32_t kMinidumpSignature = 0x504D444D; // 'MDMP'

constexpr uint32_t kStreamModuleList = 4;
constexpr uint32_t kStreamMemoryList = 5;
constexpr uint32_t kStreamMemory64List = 9;
constexpr uint32_t kStreamMemoryInfoList = 16;

// Windows PAGE_* protection constants.
constexpr uint32_t kPageNoAccess = 0x01;
constexpr uint32_t kPageReadOnly = 0x02;
constexpr uint32_t kPageReadWrite = 0x04;
constexpr uint32_t kPageWriteCopy = 0x08;
constexpr uint32_t kPageExecute = 0x10;
constexpr uint32_t kPageExecuteRead = 0x20;
constexpr uint32_t kPageExecuteReadWrite = 0x40;
constexpr uint32_t kPageExecuteWriteCopy = 0x80;

// MEM_* type constants.
constexpr uint32_t kMemPrivate = 0x20000;
constexpr uint32_t kMemMapped = 0x40000;
constexpr uint32_t kMemImage = 0x1000000;

struct MemInfo {
    uint64_t base = 0;
    uint64_t size = 0;
    uint32_t protect = 0;
    uint32_t state = 0;
    uint32_t type = 0;
};

Protect protect_from_win(uint32_t p) {
    Protect out;
    out.execute =
        (p & (kPageExecute | kPageExecuteRead | kPageExecuteReadWrite | kPageExecuteWriteCopy)) !=
        0;
    out.read = (p & (kPageReadOnly | kPageReadWrite | kPageWriteCopy | kPageExecuteRead |
                     kPageExecuteReadWrite | kPageExecuteWriteCopy)) != 0;
    out.write =
        (p & (kPageReadWrite | kPageWriteCopy | kPageExecuteReadWrite | kPageExecuteWriteCopy)) !=
        0;
    if (p == kPageNoAccess) {
        out.read = out.write = out.execute = false;
    }
    // Human-readable raw string in rwx order.
    out.raw.clear();
    if (out.read) {
        out.raw.push_back('r');
    }
    if (out.write) {
        out.raw.push_back('w');
    }
    if (out.execute) {
        out.raw.push_back('x');
    }
    return out;
}

RegionType region_type_from_win(uint32_t type) {
    if (type & kMemImage) {
        return RegionType::Image;
    }
    if (type & kMemMapped) {
        return RegionType::Mapped;
    }
    if (type & kMemPrivate) {
        return RegionType::Private;
    }
    return RegionType::Unknown;
}

// Read a MINIDUMP_STRING (u32 byte length + UTF-16LE) at rva; return UTF-8-ish
// (ASCII-folded) text. Non-ASCII code units are replaced with '?'.
std::string read_minidump_string(ByteView data, uint32_t rva) {
    const auto len = data.read<uint32_t>(rva);
    if (!len) {
        return {};
    }
    const uint32_t byte_len = *len;
    std::string out;
    const size_t chars = byte_len / 2;
    for (size_t i = 0; i < chars; ++i) {
        const auto cu = data.read<uint16_t>(static_cast<size_t>(rva) + 4 + i * 2);
        if (!cu) {
            break;
        }
        const uint16_t c = *cu;
        out.push_back(c < 0x80 ? static_cast<char>(c) : '?');
    }
    return out;
}

std::string basename_of(const std::string& path) {
    const auto pos = path.find_last_of("\\/");
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

} // namespace

Result<Snapshot> parse_minidump(ByteView data) {
    const auto sig = data.read<uint32_t>(0);
    if (!sig || *sig != kMinidumpSignature) {
        return Result<Snapshot>::fail(Status::ParseError, "not a minidump (bad 'MDMP' signature)");
    }

    const auto num_streams = data.read<uint32_t>(8);
    const auto dir_rva = data.read<uint32_t>(12);
    if (!num_streams || !dir_rva) {
        return Result<Snapshot>::fail(Status::ParseError, "truncated minidump header");
    }

    Snapshot snap;
    snap.format_version = std::to_string(kSnapshotMajorVersion) + ".0";
    snap.acquirer = "minidump";

    // Locate the streams we understand.
    uint32_t module_rva = 0, memory_rva = 0, memory64_rva = 0, meminfo_rva = 0;
    const uint32_t streams = std::min<uint32_t>(*num_streams, 4096);
    for (uint32_t i = 0; i < streams; ++i) {
        const size_t entry = static_cast<size_t>(*dir_rva) + static_cast<size_t>(i) * 12;
        const auto type = data.read<uint32_t>(entry);
        const auto rva = data.read<uint32_t>(entry + 8);
        if (!type || !rva) {
            break;
        }
        switch (*type) {
        case kStreamModuleList:
            module_rva = *rva;
            break;
        case kStreamMemoryList:
            memory_rva = *rva;
            break;
        case kStreamMemory64List:
            memory64_rva = *rva;
            break;
        case kStreamMemoryInfoList:
            meminfo_rva = *rva;
            break;
        default:
            break;
        }
    }

    // --- Memory info list (protection / type per region), best effort. ---
    std::vector<MemInfo> mem_infos;
    if (meminfo_rva != 0) {
        const auto size_of_header = data.read<uint32_t>(meminfo_rva);
        const auto size_of_entry = data.read<uint32_t>(static_cast<size_t>(meminfo_rva) + 4);
        const auto count = data.read<uint64_t>(static_cast<size_t>(meminfo_rva) + 8);
        if (size_of_header && size_of_entry && count && *size_of_entry >= 48) {
            const uint64_t n = std::min<uint64_t>(*count, 1u << 20);
            for (uint64_t i = 0; i < n; ++i) {
                const size_t base = static_cast<size_t>(meminfo_rva) + *size_of_header +
                                    static_cast<size_t>(i) * *size_of_entry;
                MemInfo mi;
                mi.base = data.read<uint64_t>(base + 0).value_or(0);
                mi.size = data.read<uint64_t>(base + 24).value_or(0);
                mi.state = data.read<uint32_t>(base + 32).value_or(0);
                mi.protect = data.read<uint32_t>(base + 36).value_or(0);
                mi.type = data.read<uint32_t>(base + 40).value_or(0);
                mem_infos.push_back(mi);
            }
        }
    }
    auto find_meminfo = [&](uint64_t addr) -> const MemInfo* {
        for (const MemInfo& mi : mem_infos) {
            if (mi.size != 0 && addr >= mi.base && addr - mi.base < mi.size) {
                return &mi;
            }
        }
        return nullptr;
    };

    // --- Module list. ---
    if (module_rva != 0) {
        const auto count = data.read<uint32_t>(module_rva);
        if (count) {
            const uint32_t n = std::min<uint32_t>(*count, 1u << 16);
            for (uint32_t i = 0; i < n; ++i) {
                const size_t base =
                    static_cast<size_t>(module_rva) + 4 + static_cast<size_t>(i) * 108;
                ModuleInfo mod;
                mod.base = data.read<uint64_t>(base + 0).value_or(0);
                mod.size = data.read<uint32_t>(base + 8).value_or(0);
                const auto name_rva = data.read<uint32_t>(base + 20).value_or(0);
                mod.path = read_minidump_string(data, name_rva);
                mod.name = basename_of(mod.path);
                snap.modules.push_back(std::move(mod));
            }
        }
    }

    // --- Memory ranges (classic MemoryList). ---
    auto add_region = [&](uint64_t start, const std::vector<uint8_t>& bytes) {
        Region r;
        r.base = start;
        r.size = bytes.size();
        r.data = bytes;
        r.state = "commit";
        if (const MemInfo* mi = find_meminfo(start)) {
            r.protect = protect_from_win(mi->protect);
            r.type = region_type_from_win(mi->type);
            if (mi->size != 0) {
                r.size = mi->size;
            }
        } else {
            r.type = RegionType::Unknown;
        }
        snap.regions.push_back(std::move(r));
    };

    if (memory_rva != 0) {
        const auto count = data.read<uint32_t>(memory_rva);
        if (count) {
            const uint32_t n = std::min<uint32_t>(*count, 1u << 20);
            for (uint32_t i = 0; i < n; ++i) {
                const size_t base =
                    static_cast<size_t>(memory_rva) + 4 + static_cast<size_t>(i) * 16;
                const auto start = data.read<uint64_t>(base + 0);
                const auto dsize = data.read<uint32_t>(base + 8);
                const auto drva = data.read<uint32_t>(base + 12);
                if (!start || !dsize || !drva) {
                    break;
                }
                auto bytes = data.bytes(*drva, *dsize);
                add_region(*start, bytes.value_or(std::vector<uint8_t>{}));
            }
        }
    }

    // --- Memory ranges (Memory64List: 64-bit sizes, contiguous blob). ---
    if (memory64_rva != 0) {
        const auto count = data.read<uint64_t>(memory64_rva);
        const auto base_rva = data.read<uint64_t>(static_cast<size_t>(memory64_rva) + 8);
        if (count && base_rva) {
            const uint64_t n = std::min<uint64_t>(*count, 1u << 20);
            uint64_t cursor = *base_rva;
            for (uint64_t i = 0; i < n; ++i) {
                const size_t desc =
                    static_cast<size_t>(memory64_rva) + 16 + static_cast<size_t>(i) * 16;
                const auto start = data.read<uint64_t>(desc + 0);
                const auto dsize = data.read<uint64_t>(desc + 8);
                if (!start || !dsize) {
                    break;
                }
                auto bytes = data.bytes(static_cast<size_t>(cursor), static_cast<size_t>(*dsize));
                add_region(*start, bytes.value_or(std::vector<uint8_t>{}));
                cursor += *dsize;
            }
        }
    }

    // Choose the first module as the main image (minidump convention).
    if (!snap.modules.empty()) {
        const ModuleInfo& main = snap.modules.front();
        snap.target.module_name = main.name;
        snap.target.module_path = main.path;
        snap.target.image_base = main.base;
        snap.target.image_size = main.size;
    }

    if (snap.regions.empty() && snap.modules.empty()) {
        return Result<Snapshot>::fail(Status::ParseError,
                                      "minidump has no module list or memory ranges we understand");
    }
    return snap;
}

Result<Snapshot> load_minidump(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        return Result<Snapshot>::fail(Status::IoError, "cannot open minidump: " + path.string());
    }
    const std::vector<uint8_t> buf((std::istreambuf_iterator<char>(f)),
                                   std::istreambuf_iterator<char>());
    return parse_minidump(ByteView(buf));
}

} // namespace dumpscore
