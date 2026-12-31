// SPDX-License-Identifier: MIT
//
// T1 header_residue
// -----------------
// Input : the target module's image, assembled from its image-type regions.
// Method: parse it as an in-memory PE and score how much of the header survived
//         (DOS magic, PE signature, PE32+ optional header, a complete section
//         table, a sane SizeOfImage, an entry point that lands in a section).
// Output: exposure 0..100. 100 == headers fully intact and re-parse cleanly, so
//         a dumper can rebuild a loadable file almost for free; 0 == nothing
//         PE-like remains (headers stripped/zeroed).
#include "dumpscore/pe.h"
#include "dumpscore/technique.h"

namespace dumpscore {
namespace {

class HeaderResidue : public Technique {
  public:
    std::string id() const override {
        return "T1";
    }
    std::string name() const override {
        return "header_residue";
    }
    double weight() const override {
        return 1.0;
    }

    TechniqueResult run(const Snapshot& snap, const AnalyzeOptions&) const override {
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
        if (!parsed) {
            r.exposure = 0.0;
            r.summary = "no PE header residue (image too small / nothing PE-like)";
            r.details["error"] = parsed.message();
            return r;
        }
        const PeImage& pe = parsed.value();

        // Component scoring, summing to 100.
        double score = 0.0;
        score += pe.has_dos_magic ? 10.0 : 0.0;
        score += pe.has_pe_signature ? 20.0 : 0.0;
        score += pe.is_pe32_plus ? 10.0 : 0.0;
        score += (pe.section_table_complete && pe.number_of_sections > 0) ? 30.0 : 0.0;
        const bool size_sane = pe.size_of_image != 0 && pe.size_of_image <= image.size() + 0x10000;
        score += size_sane ? 10.0 : 0.0;
        score += pe.entry_point_in_section() ? 20.0 : 0.0;

        r.exposure = score;
        r.details["dos_magic"] = pe.has_dos_magic;
        r.details["pe_signature"] = pe.has_pe_signature;
        r.details["pe32_plus"] = pe.is_pe32_plus;
        r.details["section_table_complete"] = pe.section_table_complete;
        r.details["number_of_sections"] = pe.number_of_sections;
        r.details["size_of_image"] = pe.size_of_image;
        r.details["size_of_image_sane"] = size_sane;
        r.details["entry_point_in_section"] = pe.entry_point_in_section();
        r.details["entry_point_rva"] = pe.entry_point_rva;

        if (score >= 90.0) {
            r.summary = "headers fully intact; image re-parses as a loadable PE";
        } else if (score >= 40.0) {
            r.summary = "partial header residue; some fields zeroed or malformed";
        } else {
            r.summary = "headers largely stripped";
        }
        return r;
    }
};

} // namespace

std::unique_ptr<Technique> make_header_residue() {
    return std::make_unique<HeaderResidue>();
}

} // namespace dumpscore
