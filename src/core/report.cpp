// SPDX-License-Identifier: MIT
#include "dumpscore/report.h"

#include <cmath>
#include <cstdio>
#include <sstream>

#include "dumpscore/version.h"

namespace dumpscore {
namespace {

// Round to two decimals so the same snapshot yields byte-identical reports.
double round2(double x) {
    return std::round(x * 100.0) / 100.0;
}

std::string to_hex(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

std::string fmt2(double x) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.2f", round2(x));
    return std::string(buf);
}

const char* color_for(double exposure) {
    if (exposure < 34.0) {
        return "\033[32m"; // green
    }
    if (exposure < 67.0) {
        return "\033[33m"; // yellow
    }
    return "\033[31m"; // red
}

std::string pad_right(const std::string& s, size_t width) {
    if (s.size() >= width) {
        return s;
    }
    return s + std::string(width - s.size(), ' ');
}

std::string pad_left(const std::string& s, size_t width) {
    if (s.size() >= width) {
        return s;
    }
    return std::string(width - s.size(), ' ') + s;
}

} // namespace

std::string verdict_for(double overall, std::optional<double> threshold) {
    if (!threshold) {
        return "pass";
    }
    return overall > *threshold ? "fail" : "pass";
}

nlohmann::json report_to_json(const Snapshot& snap, const AnalysisReport& report,
                              std::optional<double> threshold) {
    nlohmann::json j;
    j["tool"] = std::string(kProjectName);
    j["version"] = std::string(kVersion);

    nlohmann::json meta;
    meta["format_version"] = snap.format_version;
    meta["acquirer"] = snap.acquirer;
    meta["module_count"] = snap.modules.size();
    meta["region_count"] = snap.regions.size();
    nlohmann::json target;
    target["module_name"] = snap.target.module_name;
    target["module_path"] = snap.target.module_path;
    target["image_base"] = to_hex(snap.target.image_base);
    target["image_size"] = snap.target.image_size;
    target["suspended"] = snap.target.suspended;
    target["captured_before_entry"] = snap.target.captured_before_entry;
    meta["target"] = std::move(target);
    j["snapshot_meta"] = std::move(meta);

    nlohmann::json techs = nlohmann::json::array();
    for (const TechniqueResult& r : report.techniques) {
        nlohmann::json t;
        t["id"] = r.id;
        t["name"] = r.name;
        t["exposure"] = round2(r.exposure);
        t["weight"] = round2(r.weight);
        t["skipped"] = r.skipped;
        t["summary"] = r.summary;
        t["details"] = r.details;
        techs.push_back(std::move(t));
    }
    j["techniques"] = std::move(techs);

    j["overall_exposure"] = round2(report.overall_exposure);
    if (threshold) {
        j["threshold"] = round2(*threshold);
    } else {
        j["threshold"] = nullptr;
    }
    j["verdict"] = verdict_for(report.overall_exposure, threshold);
    return j;
}

std::string report_to_markdown(const Snapshot& snap, const AnalysisReport& report,
                               std::optional<double> threshold) {
    std::ostringstream os;
    os << "# " << kProjectName << " report\n\n";
    os << "**Target:** `"
       << (snap.target.module_name.empty() ? "(unknown)" : snap.target.module_name) << "`  \n";
    os << "**Image base:** `" << to_hex(snap.target.image_base) << "`  \n";
    os << "**Suspended:** " << (snap.target.suspended ? "yes" : "no")
       << "  ·  **Captured before entry:** " << (snap.target.captured_before_entry ? "yes" : "no")
       << "  \n";
    os << "**Regions:** " << snap.regions.size() << "  ·  **Modules:** " << snap.modules.size()
       << "\n\n";

    os << "| ID | Technique | Exposure | Weight | Summary |\n";
    os << "|----|-----------|---------:|-------:|---------|\n";
    for (const TechniqueResult& r : report.techniques) {
        os << "| " << r.id << " | " << r.name << " | ";
        if (r.skipped) {
            os << "skipped";
        } else {
            os << fmt2(r.exposure);
        }
        os << " | " << fmt2(r.weight) << " | " << r.summary << " |\n";
    }
    os << "\n";

    os << "**Overall exposure:** " << fmt2(report.overall_exposure) << " / 100\n\n";
    if (threshold) {
        os << "**Threshold:** " << fmt2(*threshold) << "  ·  **Verdict:** "
           << verdict_for(report.overall_exposure, threshold) << "\n";
    } else {
        os << "**Threshold:** (none)  ·  **Verdict:** "
           << verdict_for(report.overall_exposure, threshold) << "\n";
    }
    os << "\n> Higher exposure means the binary leaks more when its process memory is dumped.\n";
    return os.str();
}

std::string report_to_console(const Snapshot& snap, const AnalysisReport& report,
                              std::optional<double> threshold, const ConsoleOptions& opts) {
    std::ostringstream os;
    if (opts.quiet) {
        os << fmt2(report.overall_exposure) << "\n";
        return os.str();
    }

    const char* reset = opts.color ? "\033[0m" : "";

    os << kProjectName << " - dump-exposure report\n";
    os << "target: " << (snap.target.module_name.empty() ? "(unknown)" : snap.target.module_name)
       << "  base=" << to_hex(snap.target.image_base) << "  regions=" << snap.regions.size()
       << "\n\n";

    const size_t w_id = 3;
    const size_t w_name = 24;
    const size_t w_exp = 9;
    os << pad_right("ID", w_id) << "  " << pad_right("TECHNIQUE", w_name) << "  "
       << pad_left("EXPOSURE", w_exp) << "  SUMMARY\n";
    os << std::string(w_id + w_name + w_exp + 6 + 40, '-') << "\n";

    for (const TechniqueResult& r : report.techniques) {
        std::string exp_cell = r.skipped ? "skipped" : fmt2(r.exposure);
        os << pad_right(r.id, w_id) << "  " << pad_right(r.name, w_name) << "  ";
        if (opts.color && !r.skipped) {
            os << color_for(r.exposure) << pad_left(exp_cell, w_exp) << reset;
        } else {
            os << pad_left(exp_cell, w_exp);
        }
        os << "  " << r.summary << "\n";
    }

    os << "\n";
    const std::string overall = fmt2(report.overall_exposure);
    os << "OVERALL EXPOSURE: ";
    if (opts.color) {
        os << color_for(report.overall_exposure) << overall << reset;
    } else {
        os << overall;
    }
    os << " / 100\n";

    const std::string verdict = verdict_for(report.overall_exposure, threshold);
    os << "VERDICT: " << verdict;
    if (threshold) {
        os << "  (threshold " << fmt2(*threshold) << ")";
    } else {
        os << "  (no threshold set)";
    }
    os << "\n";
    return os.str();
}

} // namespace dumpscore
