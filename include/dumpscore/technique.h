// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_TECHNIQUE_H
#define DUMPSCORE_TECHNIQUE_H

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "dumpscore/snapshot.h"

namespace dumpscore {

/// Options shared by every technique.
struct AnalyzeOptions {
    std::vector<std::string> canaries;  // strings/hex that must not appear in a dump
    std::filesystem::path snapshot_dir; // where T4 writes rebuilt images
    bool write_rebuilt = true;          // allow T4 to emit rebuilt/<module>.rebuilt.bin
};

/// The output of one technique. exposure is 0..100 where HIGHER means MORE
/// exposed (worse). A technique that cannot run sets skipped=true and explains
/// why in summary; it never silently passes and never throws.
struct TechniqueResult {
    std::string id;
    std::string name;
    double exposure = 0.0;
    double weight = 1.0;
    bool skipped = false;
    std::string summary;
    nlohmann::json details = nlohmann::json::object();
};

/// Common interface for every dump-exposure technique.
class Technique {
  public:
    virtual ~Technique() = default;
    virtual std::string id() const = 0;
    virtual std::string name() const = 0;
    virtual double weight() const = 0;
    virtual TechniqueResult run(const Snapshot& snap, const AnalyzeOptions& opts) const = 0;
};

// Factories (defined in src/core/techniques/*.cpp).
std::unique_ptr<Technique> make_header_residue();         // T1
std::unique_ptr<Technique> make_plaintext_code();         // T2
std::unique_ptr<Technique> make_iat_reconstructability(); // T3
std::unique_ptr<Technique> make_rebuild_feasibility();    // T4
std::unique_ptr<Technique> make_secret_residue();         // T5
std::unique_ptr<Technique> make_entry_timing();           // T6

} // namespace dumpscore

#endif // DUMPSCORE_TECHNIQUE_H
