// SPDX-License-Identifier: MIT
#include "dumpscore/registry.h"

#include <algorithm>

namespace dumpscore {

std::vector<std::unique_ptr<Technique>> make_default_battery() {
    std::vector<std::unique_ptr<Technique>> battery;
    battery.push_back(make_header_residue());
    battery.push_back(make_plaintext_code());
    battery.push_back(make_iat_reconstructability());
    battery.push_back(make_rebuild_feasibility());
    battery.push_back(make_secret_residue());
    battery.push_back(make_entry_timing());
    return battery;
}

double compute_overall(const std::vector<TechniqueResult>& results) {
    double weight_sum = 0.0;
    double accum = 0.0;
    bool canary_hit = false;

    for (const TechniqueResult& r : results) {
        if (r.id == "T5" && r.details.is_object() && r.details.value("canary_hit", false)) {
            canary_hit = true;
        }
        if (r.skipped) {
            continue; // skipped techniques contribute nothing
        }
        const double w = std::max(0.0, r.weight);
        weight_sum += w;
        accum += w * std::clamp(r.exposure, 0.0, 100.0);
    }

    double overall = (weight_sum > 0.0) ? accum / weight_sum : 0.0;
    if (canary_hit) {
        // A plaintext secret in the dump is catastrophic: force the ceiling.
        overall = 100.0;
    }
    return std::clamp(overall, 0.0, 100.0);
}

AnalysisReport run_battery(const std::vector<std::unique_ptr<Technique>>& battery,
                           const Snapshot& snap, const AnalyzeOptions& opts) {
    AnalysisReport report;
    report.techniques.reserve(battery.size());
    for (const auto& t : battery) {
        TechniqueResult r = t->run(snap, opts);
        if (r.id.empty()) {
            r.id = t->id();
        }
        if (r.name.empty()) {
            r.name = t->name();
        }
        r.exposure = std::clamp(r.exposure, 0.0, 100.0);
        report.techniques.push_back(std::move(r));
    }
    report.overall_exposure = compute_overall(report.techniques);
    return report;
}

AnalysisReport run_battery(const Snapshot& snap, const AnalyzeOptions& opts) {
    return run_battery(make_default_battery(), snap, opts);
}

} // namespace dumpscore
