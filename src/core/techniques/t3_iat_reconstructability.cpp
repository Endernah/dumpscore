// SPDX-License-Identifier: MIT
//
// T3 iat_reconstructability
// -------------------------
// Input : the target image (for the import directory) plus the manifest module
//         map and writable regions.
// Method: discover import thunks either from the PE import directory (the IAT
//         holds resolved absolute pointers once mapped) or, if the directory is
//         gone, by scanning writable regions for runs of pointers that land in
//         other modules' ranges. Each thunk is then resolved against that
//         module's exports (exact base+rva match), or counted as the weaker
//         "points into a module" signal when no export list is available.
// Output: exposure = percent of discovered thunks that are resolvable. A high
//         score means an attacker can rebuild the import table from the dump.
#include <algorithm>
#include <cstdint>

#include "dumpscore/pe.h"
#include "dumpscore/technique.h"

namespace dumpscore {
namespace {

constexpr size_t kPtr = 8; // x86-64 thunk width
constexpr uint32_t kMaxDescriptors = 4096;
constexpr uint32_t kMaxThunksPerDll = 1u << 16;
constexpr size_t kMaxThunksTotal = 1u << 20;
constexpr size_t kMinHeuristicRun = 3;

bool resolves_to_export(const ModuleInfo& m, uint64_t addr) {
    const uint64_t rva = addr - m.base;
    for (const ExportEntry& e : m.exports) {
        if (e.rva == rva) {
            return true;
        }
    }
    return false;
}

// Parse the import directory and collect in-memory IAT pointer values.
std::vector<uint64_t> thunks_from_header(const PeImage& pe, ByteView image) {
    std::vector<uint64_t> thunks;
    const auto dir = pe.directory(PeImage::kDirImport);
    if (!dir || dir->rva == 0 || dir->size == 0) {
        return thunks;
    }
    for (uint32_t d = 0; d < kMaxDescriptors; ++d) {
        const size_t base = static_cast<size_t>(dir->rva) + static_cast<size_t>(d) * 20;
        const auto original_first_thunk = image.read<uint32_t>(base + 0);
        const auto name_rva = image.read<uint32_t>(base + 12);
        const auto first_thunk = image.read<uint32_t>(base + 16);
        if (!first_thunk) {
            break;
        }
        // All-zero descriptor terminates the array.
        if (original_first_thunk.value_or(0) == 0 && name_rva.value_or(0) == 0 &&
            *first_thunk == 0) {
            break;
        }
        if (*first_thunk == 0) {
            continue;
        }
        for (uint32_t i = 0; i < kMaxThunksPerDll; ++i) {
            const size_t slot = static_cast<size_t>(*first_thunk) + static_cast<size_t>(i) * kPtr;
            const auto val = image.read<uint64_t>(slot);
            if (!val || *val == 0) {
                break;
            }
            thunks.push_back(*val);
            if (thunks.size() >= kMaxThunksTotal) {
                return thunks;
            }
        }
    }
    return thunks;
}

// Heuristic fallback: runs of pointers in writable regions that land in modules.
std::vector<uint64_t> thunks_from_heuristic(const Snapshot& snap) {
    std::vector<uint64_t> thunks;
    std::vector<uint64_t> run;
    auto flush = [&] {
        if (run.size() >= kMinHeuristicRun) {
            thunks.insert(thunks.end(), run.begin(), run.end());
        }
        run.clear();
    };
    for (const Region& region : snap.regions) {
        if (!region.writable() || region.data.empty()) {
            continue;
        }
        const ByteView bv = region.view();
        for (size_t off = 0; off + kPtr <= bv.size(); off += kPtr) {
            const uint64_t val = bv.read<uint64_t>(off).value();
            if (val != 0 && snap.module_at(val) != nullptr) {
                run.push_back(val);
            } else {
                flush();
            }
            if (thunks.size() >= kMaxThunksTotal) {
                return thunks;
            }
        }
        flush();
    }
    return thunks;
}

class IatReconstructability : public Technique {
  public:
    std::string id() const override {
        return "T3";
    }
    std::string name() const override {
        return "iat_reconstructability";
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
        std::vector<uint64_t> thunks;
        std::string method = "none";
        if (!image.empty()) {
            const auto parsed = parse_in_memory_pe(ByteView(image));
            if (parsed) {
                thunks = thunks_from_header(parsed.value(), ByteView(image));
                if (!thunks.empty()) {
                    method = "header";
                }
            }
        }
        if (thunks.empty()) {
            thunks = thunks_from_heuristic(snap);
            if (!thunks.empty()) {
                method = "heuristic";
            }
        }

        if (thunks.empty()) {
            r.exposure = 0.0;
            r.summary = "no import thunks discovered (import table not reconstructable)";
            r.details["method"] = method;
            r.details["thunks_discovered"] = 0;
            return r;
        }

        bool have_exports = false;
        for (const ModuleInfo& m : snap.modules) {
            if (!m.exports.empty()) {
                have_exports = true;
                break;
            }
        }

        size_t strong = 0;      // resolved to a named export
        size_t into_module = 0; // lands in a module, no export match
        for (uint64_t v : thunks) {
            const ModuleInfo* m = snap.module_at(v);
            if (!m) {
                continue;
            }
            ++into_module;
            if (resolves_to_export(*m, v)) {
                ++strong;
            }
        }

        const double discovered = static_cast<double>(thunks.size());
        double score;
        if (have_exports) {
            score = static_cast<double>(strong) / discovered;
        } else {
            // Weaker signal: thunks land in modules but we cannot name the
            // export. Discount because the reconstruction is unverified.
            score = 0.75 * static_cast<double>(into_module) / discovered;
        }
        r.exposure = 100.0 * score;

        r.details["method"] = method;
        r.details["thunks_discovered"] = thunks.size();
        r.details["resolved_exports"] = strong;
        r.details["into_module"] = into_module;
        r.details["have_export_lists"] = have_exports;

        if (r.exposure >= 75.0) {
            r.summary = "import thunks resolve cleanly; IAT is reconstructable from the dump";
        } else if (r.exposure >= 25.0) {
            r.summary = "some import thunks resolve; IAT is partly reconstructable";
        } else {
            r.summary = "few/no import thunks resolve";
        }
        return r;
    }
};

} // namespace

std::unique_ptr<Technique> make_iat_reconstructability() {
    return std::make_unique<IatReconstructability>();
}

} // namespace dumpscore
