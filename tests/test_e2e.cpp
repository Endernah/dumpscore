// SPDX-License-Identifier: MIT
//
// End-to-end: generate the three synthetic snapshots, run the full battery, and
// assert the scoreboard behaves (leaky > partial > sealed, a canary forces
// T5 = 100 and the overall to its ceiling, and the threshold verdict works).
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

#include "dumpscore/registry.h"
#include "dumpscore/report.h"
#include "dumpscore/snapshot.h"
#include "dumpscore/technique.h"

#include "fixtures_lib.h"
#include "test_util.h"

using namespace dumpscore;
namespace fs = std::filesystem;

namespace {

const TechniqueResult* find(const AnalysisReport& r, const std::string& id) {
    for (const TechniqueResult& t : r.techniques) {
        if (t.id == id) {
            return &t;
        }
    }
    return nullptr;
}

double analyze_overall(const fs::path& dir, AnalysisReport& out) {
    auto loaded = load_snapshot(dir);
    DS_CHECK_MSG(static_cast<bool>(loaded), loaded.message());
    if (!loaded) {
        return -1.0;
    }
    AnalyzeOptions opts;
    opts.snapshot_dir = dir;
    opts.write_rebuilt = true;
    out = run_battery(loaded.value(), opts);
    return out.overall_exposure;
}

} // namespace

int main() {
    const fs::path root = fs::temp_directory_path() / "dumpscore_e2e_run";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "leaky", ec);
    fs::create_directories(root / "sealed", ec);
    fs::create_directories(root / "partial", ec);

    ds_fixtures::write_leaky(root / "leaky");
    ds_fixtures::write_sealed(root / "sealed");
    ds_fixtures::write_partial(root / "partial");

    AnalysisReport leaky, sealed, partial;
    const double l = analyze_overall(root / "leaky", leaky);
    const double s = analyze_overall(root / "sealed", sealed);
    const double p = analyze_overall(root / "partial", partial);

    std::fprintf(stderr, "overall: leaky=%.2f partial=%.2f sealed=%.2f\n", l, p, s);

    DS_CHECK_MSG(l > p, "leaky should out-expose partial");
    DS_CHECK_MSG(p > s, "partial should out-expose sealed");
    DS_CHECK(l >= 80.0);
    DS_CHECK(s <= 10.0);
    DS_CHECK(p > 20.0 && p < 80.0);

    // Per-technique sanity for leaky.
    if (const auto* t1 = find(leaky, "T1")) {
        DS_CHECK(t1->exposure >= 90.0);
    }
    if (const auto* t2 = find(leaky, "T2")) {
        DS_CHECK(t2->exposure >= 50.0);
    }
    if (const auto* t3 = find(leaky, "T3")) {
        DS_CHECK(t3->exposure >= 90.0);
    }
    if (const auto* t4 = find(leaky, "T4")) {
        DS_CHECK(t4->exposure >= 90.0);
    }
    // sealed: headers stripped, code packed.
    if (const auto* t1 = find(sealed, "T1")) {
        DS_CHECK(t1->exposure <= 10.0);
    }
    if (const auto* t2 = find(sealed, "T2")) {
        DS_CHECK(t2->exposure <= 10.0);
    }
    // partial: intact headers, packed code.
    if (const auto* t1 = find(partial, "T1")) {
        DS_CHECK(t1->exposure >= 90.0);
    }
    if (const auto* t2 = find(partial, "T2")) {
        DS_CHECK(t2->exposure <= 10.0);
    }

    // T6 is skipped when there is no pre-entry snapshot.
    if (const auto* t6 = find(leaky, "T6")) {
        DS_CHECK(t6->skipped);
    }

    // Rebuilt artifact was written for leaky and never executed.
    DS_CHECK(fs::exists(root / "leaky" / "rebuilt" / "app.exe.rebuilt.bin", ec));

    // Canary forces T5 = 100 and the overall to its ceiling.
    {
        auto loaded = load_snapshot(root / "leaky");
        DS_CHECK(static_cast<bool>(loaded));
        if (loaded) {
            AnalyzeOptions opts;
            opts.snapshot_dir = root / "leaky";
            opts.canaries = {ds_fixtures::kLeakyCanary};
            const AnalysisReport r = run_battery(loaded.value(), opts);
            const TechniqueResult* t5 = find(r, "T5");
            DS_CHECK(t5 != nullptr);
            if (t5) {
                DS_CHECK(std::abs(t5->exposure - 100.0) < 1e-9);
                DS_CHECK(t5->details.value("canary_hit", false));
            }
            DS_CHECK(std::abs(r.overall_exposure - 100.0) < 1e-9);
        }
    }

    // Threshold verdict / exit mapping.
    DS_CHECK(verdict_for(l, std::optional<double>(50.0)) == std::string("fail"));
    DS_CHECK(verdict_for(s, std::optional<double>(50.0)) == std::string("pass"));
    DS_CHECK(verdict_for(l, std::nullopt) == std::string("pass"));

    // Determinism: same snapshot, byte-identical JSON.
    {
        auto a = load_snapshot(root / "partial");
        auto b = load_snapshot(root / "partial");
        if (a && b) {
            AnalyzeOptions opts;
            opts.snapshot_dir = root / "partial";
            opts.write_rebuilt = false;
            const auto ja = report_to_json(a.value(), run_battery(a.value(), opts), std::nullopt);
            const auto jb = report_to_json(b.value(), run_battery(b.value(), opts), std::nullopt);
            DS_CHECK(ja.dump() == jb.dump());
        }
    }

    fs::remove_all(root, ec);
    return ds_summary();
}
