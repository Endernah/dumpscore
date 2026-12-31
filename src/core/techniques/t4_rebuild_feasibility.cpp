// SPDX-License-Identifier: MIT
//
// T4 rebuild_feasibility
// ----------------------
// Input : the target module's assembled in-memory image.
// Method: reconstruct a file-aligned PE from the mapped image the way a dump
//         fixer does -- lay sections out so file offset == RVA (raw == virtual),
//         make FileAlignment == SectionAlignment, patch the section headers to
//         match -- write it to <snapshot>/rebuilt/<module>.rebuilt.bin, then
//         RE-PARSE and STRUCTURALLY validate the result (reparse, complete and
//         non-overlapping section table, entry point in a section, consistent
//         data directories, SizeOfImage covers the sections).
//
//         The rebuilt image is NEVER executed, loaded, or mapped. "Rebuild"
//         here means parse-and-validate only. Nothing in dumpscore runs
//         captured or reconstructed code.
// Output: exposure = structural-validity score of the rebuilt image (0..100).
#include <algorithm>
#include <cstring>
#include <fstream>

#include "dumpscore/pe.h"
#include "dumpscore/technique.h"

namespace dumpscore {
namespace {

uint32_t align_up(uint32_t value, uint32_t alignment) {
    if (alignment == 0) {
        return value;
    }
    const uint64_t a = alignment;
    const uint64_t v = value;
    return static_cast<uint32_t>(((v + a - 1) / a) * a);
}

void write_u32(std::vector<uint8_t>& buf, size_t offset, uint32_t value) {
    if (offset + 4 <= buf.size()) {
        std::memcpy(buf.data() + offset, &value, 4);
    }
}

std::string sanitize_filename(std::string name) {
    if (name.empty()) {
        name = "target";
    }
    for (char& c : name) {
        if (c == '/' || c == '\\' || c == ':') {
            c = '_';
        }
    }
    return name;
}

// Reconstruct a file-aligned PE in-place from the mapped image.
std::vector<uint8_t> reconstruct(const PeImage& pe, const std::vector<uint8_t>& image) {
    std::vector<uint8_t> rebuilt = image;

    const uint32_t new_file_align = pe.section_alignment ? pe.section_alignment : 0x1000;

    // Patch FileAlignment (optional header + 36) to equal SectionAlignment.
    const size_t oh = static_cast<size_t>(pe.e_lfanew) + 4 + 20;
    write_u32(rebuilt, oh + 36, new_file_align);

    // Patch each section header: PointerToRawData = VirtualAddress,
    // SizeOfRawData = align_up(VirtualSize, FileAlignment).
    const size_t sect = oh + pe.size_of_optional_header;
    for (size_t i = 0; i < pe.sections.size(); ++i) {
        const PeSection& s = pe.sections[i];
        const size_t so = sect + i * 40;
        const uint32_t raw_size =
            align_up(s.virtual_size ? s.virtual_size : s.raw_size, new_file_align);
        write_u32(rebuilt, so + 16, raw_size);                                 // SizeOfRawData
        write_u32(rebuilt, so + 20, static_cast<uint32_t>(s.virtual_address)); // PointerToRawData
    }
    return rebuilt;
}

// Structural validation of the rebuilt image; returns [0,100].
double validate(const PeImage& pe, size_t image_size, nlohmann::json& details) {
    double score = 0.0;

    const bool reparse_ok = pe.has_dos_magic && pe.has_pe_signature && pe.is_pe32_plus;
    if (reparse_ok) {
        score += 25.0;
    }

    const bool section_table_ok = pe.section_table_complete && pe.number_of_sections > 0;
    if (section_table_ok) {
        score += 20.0;
    }

    // Non-overlapping, in-bounds sections.
    bool sections_ok = section_table_ok;
    uint64_t max_end = 0;
    {
        std::vector<std::pair<uint64_t, uint64_t>> ranges; // [start, end)
        for (const PeSection& s : pe.sections) {
            const uint64_t extent =
                align_up(std::max(s.virtual_size, s.raw_size), pe.section_alignment);
            if (extent == 0) {
                continue;
            }
            const uint64_t start = s.virtual_address;
            const uint64_t end = start + extent;
            if (end > image_size + pe.section_alignment) {
                sections_ok = false;
            }
            max_end = std::max(max_end, end);
            ranges.emplace_back(start, end);
        }
        std::sort(ranges.begin(), ranges.end());
        for (size_t i = 1; i < ranges.size(); ++i) {
            if (ranges[i].first < ranges[i - 1].second) {
                sections_ok = false;
                break;
            }
        }
    }
    if (sections_ok) {
        score += 20.0;
    }

    const bool entry_ok = pe.entry_point_in_section();
    if (entry_ok) {
        score += 15.0;
    }

    // Data directories point inside the image (headers or a section).
    bool dirs_ok = true;
    for (const PeDataDirectory& d : pe.data_directories) {
        if (d.rva == 0) {
            continue;
        }
        const bool in_headers = d.rva < pe.size_of_headers;
        const bool in_section = pe.section_containing_rva(d.rva) != nullptr;
        if (d.rva >= image_size || (!in_headers && !in_section)) {
            dirs_ok = false;
            break;
        }
    }
    if (dirs_ok) {
        score += 10.0;
    }

    const bool size_ok =
        pe.size_of_image != 0 && pe.size_of_image + pe.section_alignment >= max_end;
    if (size_ok) {
        score += 10.0;
    }

    details["reparse_ok"] = reparse_ok;
    details["section_table_ok"] = section_table_ok;
    details["sections_non_overlapping_in_bounds"] = sections_ok;
    details["entry_point_in_section"] = entry_ok;
    details["data_directories_consistent"] = dirs_ok;
    details["size_of_image_covers_sections"] = size_ok;
    return score;
}

class RebuildFeasibility : public Technique {
  public:
    std::string id() const override {
        return "T4";
    }
    std::string name() const override {
        return "rebuild_feasibility";
    }
    double weight() const override {
        return 1.0;
    }

    TechniqueResult run(const Snapshot& snap, const AnalyzeOptions& opts) const override {
        TechniqueResult r;
        r.id = id();
        r.name = name();
        r.weight = weight();

        const std::vector<uint8_t> image = snap.assemble_target_image();
        if (image.empty()) {
            r.skipped = true;
            r.summary = "skipped: no image-type regions for the target module";
            return r;
        }

        const auto parsed = parse_in_memory_pe(ByteView(image));
        if (!parsed || !parsed.value().has_pe_signature) {
            r.exposure = 0.0;
            r.summary = "image is not PE-like; cannot rebuild a loadable file";
            return r;
        }
        const PeImage& pe = parsed.value();

        const std::vector<uint8_t> rebuilt = reconstruct(pe, image);

        // Re-parse the rebuilt bytes (raw == virtual, so RVA indexing holds).
        const auto reparsed = parse_in_memory_pe(ByteView(rebuilt));
        if (!reparsed) {
            r.exposure = 0.0;
            r.summary = "rebuilt image failed to re-parse";
            return r;
        }

        r.exposure = validate(reparsed.value(), rebuilt.size(), r.details);

        // Persist the rebuilt image for inspection (never executed).
        std::string out_rel;
        if (opts.write_rebuilt && !opts.snapshot_dir.empty()) {
            std::error_code ec;
            const std::filesystem::path dir = opts.snapshot_dir / "rebuilt";
            std::filesystem::create_directories(dir, ec);
            const std::string fname = sanitize_filename(snap.target.module_name) + ".rebuilt.bin";
            const std::filesystem::path out = dir / fname;
            std::ofstream f(out, std::ios::binary);
            if (f) {
                f.write(reinterpret_cast<const char*>(rebuilt.data()),
                        static_cast<std::streamsize>(rebuilt.size()));
                out_rel = (std::filesystem::path("rebuilt") / fname).generic_string();
            }
        }
        r.details["rebuilt_file"] = out_rel;
        r.details["rebuilt_size"] = rebuilt.size();

        if (r.exposure >= 90.0) {
            r.summary = "rebuilt image is a structurally valid, loadable PE";
        } else if (r.exposure >= 50.0) {
            r.summary = "rebuilt image is partly valid; some structure must be repaired by hand";
        } else {
            r.summary = "rebuilt image is badly malformed; reconstruction is hard";
        }
        return r;
    }
};

} // namespace

std::unique_ptr<Technique> make_rebuild_feasibility() {
    return std::make_unique<RebuildFeasibility>();
}

} // namespace dumpscore
