// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_REGISTRY_H
#define DUMPSCORE_REGISTRY_H

#include <memory>
#include <vector>

#include "dumpscore/technique.h"

namespace dumpscore {

struct AnalysisReport {
    std::vector<TechniqueResult> techniques;
    double overall_exposure = 0.0;
};

/// Build the default technique battery (T1..T6) in presentation order.
std::vector<std::unique_ptr<Technique>> make_default_battery();

/// Run the default battery against a snapshot and compute overall exposure.
AnalysisReport run_battery(const Snapshot& snap, const AnalyzeOptions& opts);

/// Run a caller-provided battery (used by tests).
AnalysisReport run_battery(const std::vector<std::unique_ptr<Technique>>& battery,
                           const Snapshot& snap, const AnalyzeOptions& opts);

/// Weighted-mean exposure over the technique results, with the overrides
/// documented in docs/REPORT.md: skipped techniques are excluded; a T5 canary
/// hit (details["canary_hit"] == true) forces the overall to 100.
double compute_overall(const std::vector<TechniqueResult>& results);

} // namespace dumpscore

#endif // DUMPSCORE_REGISTRY_H
