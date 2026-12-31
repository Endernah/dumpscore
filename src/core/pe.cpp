// SPDX-License-Identifier: MIT
#include "dumpscore/pe.h"

#include <algorithm>

namespace dumpscore {
namespace {

// IMAGE_SCN_MEM_* characteristics.
constexpr uint32_t kScnMemExecute = 0x20000000;
constexpr uint32_t kScnMemRead = 0x40000000;
constexpr uint32_t kScnMemWrite = 0x80000000;

// Bound the work we do on a hostile section count.
constexpr uint16_t kMaxSections = 96;

std::string trim_section_name(const std::vector<uint8_t>& raw) {
    std::string name;
    for (uint8_t b : raw) {
        if (b == 0) {
            break;
        }
        name.push_back(static_cast<char>(b));
    }
    return name;
}

} // namespace

bool PeSection::executable() const {
    return (characteristics & kScnMemExecute) != 0;
}
bool PeSection::readable() const {
    return (characteristics & kScnMemRead) != 0;
}
bool PeSection::writable() const {
    return (characteristics & kScnMemWrite) != 0;
}

std::optional<PeDataDirectory> PeImage::directory(int index) const {
    if (index < 0 || static_cast<size_t>(index) >= data_directories.size()) {
        return std::nullopt;
    }
    return data_directories[static_cast<size_t>(index)];
}

const PeSection* PeImage::section_containing_rva(uint64_t rva) const {
    for (const PeSection& s : sections) {
        const uint64_t extent = std::max<uint64_t>(s.virtual_size, s.raw_size);
        if (extent == 0) {
            continue;
        }
        if (rva >= s.virtual_address && rva - s.virtual_address < extent) {
            return &s;
        }
    }
    return nullptr;
}

bool PeImage::entry_point_in_section() const {
    if (entry_point_rva == 0) {
        return false; // a zero entry point is not "in a section" for our purposes
    }
    return section_containing_rva(entry_point_rva) != nullptr;
}

Result<PeImage> parse_in_memory_pe(ByteView image) {
    PeImage pe;

    const auto mz = image.read<uint16_t>(0);
    if (!mz) {
        return Result<PeImage>::fail(Status::ParseError, "image too small for a DOS header");
    }
    pe.has_dos_magic = (*mz == kDosMagic);

    const auto lfanew = image.read<uint32_t>(0x3C);
    if (!lfanew) {
        return pe; // DOS stub truncated; nothing more to read
    }
    pe.e_lfanew = *lfanew;

    const auto sig = image.read<uint32_t>(pe.e_lfanew);
    pe.has_pe_signature = (sig && *sig == kPeSignature);
    if (!pe.has_pe_signature) {
        return pe;
    }

    // IMAGE_FILE_HEADER begins right after the 4-byte signature.
    const size_t fh = static_cast<size_t>(pe.e_lfanew) + 4;
    pe.machine = image.read<uint16_t>(fh + 0).value_or(0);
    pe.number_of_sections = image.read<uint16_t>(fh + 2).value_or(0);
    pe.size_of_optional_header = image.read<uint16_t>(fh + 16).value_or(0);
    pe.characteristics = image.read<uint16_t>(fh + 18).value_or(0);

    // IMAGE_OPTIONAL_HEADER64.
    const size_t oh = fh + 20;
    const auto magic = image.read<uint16_t>(oh + 0);
    pe.is_pe32_plus = (magic && *magic == kOptMagicPe32Plus);
    if (pe.is_pe32_plus) {
        pe.entry_point_rva = image.read<uint32_t>(oh + 16).value_or(0);
        pe.preferred_image_base = image.read<uint64_t>(oh + 24).value_or(0);
        pe.section_alignment = image.read<uint32_t>(oh + 32).value_or(0);
        pe.file_alignment = image.read<uint32_t>(oh + 36).value_or(0);
        pe.size_of_image = image.read<uint32_t>(oh + 56).value_or(0);
        pe.size_of_headers = image.read<uint32_t>(oh + 60).value_or(0);
        pe.number_of_rva_and_sizes = image.read<uint32_t>(oh + 108).value_or(0);

        const size_t dd = oh + 112;
        const uint32_t ndirs = std::min<uint32_t>(pe.number_of_rva_and_sizes, 16);
        for (uint32_t i = 0; i < ndirs; ++i) {
            PeDataDirectory d;
            d.rva = image.read<uint32_t>(dd + static_cast<size_t>(i) * 8 + 0).value_or(0);
            d.size = image.read<uint32_t>(dd + static_cast<size_t>(i) * 8 + 4).value_or(0);
            pe.data_directories.push_back(d);
        }
    }

    // Section headers follow the optional header.
    const size_t sect = oh + pe.size_of_optional_header;
    const uint16_t declared = pe.number_of_sections;
    const uint16_t cap = std::min<uint16_t>(declared, kMaxSections);
    bool complete = (declared > 0);
    for (uint16_t i = 0; i < cap; ++i) {
        const size_t so = sect + static_cast<size_t>(i) * 40;
        const auto nameb = image.bytes(so, 8);
        if (!nameb) {
            complete = false;
            break;
        }
        PeSection s;
        s.name = trim_section_name(*nameb);
        s.virtual_size = image.read<uint32_t>(so + 8).value_or(0);
        s.virtual_address = image.read<uint32_t>(so + 12).value_or(0);
        s.raw_size = image.read<uint32_t>(so + 16).value_or(0);
        s.raw_ptr = image.read<uint32_t>(so + 20).value_or(0);
        s.characteristics = image.read<uint32_t>(so + 36).value_or(0);
        pe.sections.push_back(std::move(s));
    }
    if (cap < declared) {
        complete = false;
    }
    pe.section_table_complete = complete;

    return pe;
}

} // namespace dumpscore
