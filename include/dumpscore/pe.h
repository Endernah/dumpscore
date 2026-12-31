// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_PE_H
#define DUMPSCORE_PE_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "dumpscore/result.h"
#include "dumpscore/span.h"

namespace dumpscore {

// Raw PE structure constants (justified in RE/pe-in-memory.md).
constexpr uint16_t kDosMagic = 0x5A4D;        // 'MZ'
constexpr uint32_t kPeSignature = 0x00004550; // 'PE\0\0'
constexpr uint16_t kOptMagicPe32Plus = 0x020B;
constexpr uint16_t kMachineAmd64 = 0x8664;

struct PeSection {
    std::string name;
    uint32_t virtual_size = 0;
    uint64_t virtual_address = 0; // RVA
    uint32_t raw_size = 0;
    uint32_t raw_ptr = 0;
    uint32_t characteristics = 0;

    bool executable() const; // IMAGE_SCN_MEM_EXECUTE
    bool readable() const;   // IMAGE_SCN_MEM_READ
    bool writable() const;   // IMAGE_SCN_MEM_WRITE
};

struct PeDataDirectory {
    uint32_t rva = 0;
    uint32_t size = 0;
};

/// A best-effort parse of a PE image *as mapped in memory* (sections sit at
/// their RVAs, not file offsets). Offsets into the input ByteView are RVAs.
/// Only PE32+ (x86-64) images are meaningfully supported.
///
/// The boolean flags describe how much of the header survived, which is exactly
/// what T1 (header_residue) scores. parse_in_memory_pe never throws; it returns
/// an error only when nothing PE-like exists at all.
struct PeImage {
    bool has_dos_magic = false;    // 'MZ' at offset 0
    bool has_pe_signature = false; // 'PE\0\0' at e_lfanew
    bool is_pe32_plus = false;     // optional header magic 0x20B
    uint32_t e_lfanew = 0;
    uint16_t machine = 0;
    uint16_t number_of_sections = 0;
    uint16_t size_of_optional_header = 0;
    uint16_t characteristics = 0;
    uint64_t preferred_image_base = 0;
    uint64_t entry_point_rva = 0;
    uint32_t size_of_image = 0;
    uint32_t size_of_headers = 0;
    uint32_t section_alignment = 0;
    uint32_t file_alignment = 0;
    uint32_t number_of_rva_and_sizes = 0;
    bool section_table_complete = false; // all declared section headers present
    std::vector<PeDataDirectory> data_directories;
    std::vector<PeSection> sections;

    static constexpr int kDirExport = 0;
    static constexpr int kDirImport = 1;
    static constexpr int kDirBaseReloc = 5;
    static constexpr int kDirIat = 12;

    std::optional<PeDataDirectory> directory(int index) const;
    const PeSection* section_containing_rva(uint64_t rva) const;
    bool entry_point_in_section() const;
};

/// Parse a PE image from an in-memory view. Input: the mapped image bytes
/// (RVA 0 == start of view). Output: a PeImage with the validity flags set.
/// Method: bounds-checked walk of DOS -> NT -> optional header -> section table.
/// Returns an error only when there is no DOS stub / nothing PE-like.
Result<PeImage> parse_in_memory_pe(ByteView image);

} // namespace dumpscore

#endif // DUMPSCORE_PE_H
