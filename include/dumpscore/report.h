// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_REPORT_H
#define DUMPSCORE_REPORT_H

#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "dumpscore/registry.h"
#include "dumpscore/snapshot.h"

namespace dumpscore {

/// "pass" when overall <= threshold (or no threshold); "fail" otherwise.
std::string verdict_for(double overall, std::optional<double> threshold);

/// Stable machine-readable report. Schema documented in docs/REPORT.md.
/// Contains no wall-clock timestamp so the same snapshot yields byte-identical
/// JSON (determinism requirement).
nlohmann::json report_to_json(const Snapshot& snap, const AnalysisReport& report,
                              std::optional<double> threshold);

/// Human-readable, PR-pasteable Markdown of the same data.
std::string report_to_markdown(const Snapshot& snap, const AnalysisReport& report,
                               std::optional<double> threshold);

struct ConsoleOptions {
    bool color = false; // only when stdout is a TTY and NO_COLOR is unset
    bool quiet = false; // print only the overall score
};

/// Compact console rendering (a technique table + overall + verdict).
std::string report_to_console(const Snapshot& snap, const AnalysisReport& report,
                              std::optional<double> threshold, const ConsoleOptions& opts);

} // namespace dumpscore

#endif // DUMPSCORE_REPORT_H
