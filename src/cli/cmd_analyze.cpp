// SPDX-License-Identifier: MIT
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "dumpscore/registry.h"
#include "dumpscore/report.h"
#include "dumpscore/snapshot.h"

#include "cli.h"

#ifdef _WIN32
#include <io.h>
#define DS_ISATTY _isatty
#define DS_FILENO _fileno
#else
#include <unistd.h>
#define DS_ISATTY isatty
#define DS_FILENO fileno
#endif

namespace dumpscore::cli {
namespace {

bool stdout_is_tty() {
    return DS_ISATTY(DS_FILENO(stdout)) != 0;
}

std::optional<double> parse_double(const std::string& s) {
    errno = 0;
    char* end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (end == s.c_str() || *end != '\0' || errno != 0) {
        return std::nullopt;
    }
    return v;
}

// Load canaries: one per line, trimmed, blank and '#' comment lines skipped.
std::optional<std::vector<std::string>> load_canaries(const std::string& path) {
    std::ifstream f(path);
    if (!f) {
        return std::nullopt;
    }
    std::vector<std::string> out;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        size_t b = line.find_first_not_of(" \t");
        if (b == std::string::npos) {
            continue;
        }
        size_t e = line.find_last_not_of(" \t");
        const std::string trimmed = line.substr(b, e - b + 1);
        if (trimmed.empty() || trimmed[0] == '#') {
            continue;
        }
        out.push_back(trimmed);
    }
    return out;
}

bool write_text(const std::filesystem::path& path, const std::string& text) {
    std::ofstream f(path, std::ios::binary);
    if (!f) {
        return false;
    }
    f.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(f);
}

} // namespace

int run_analyze(const std::vector<std::string>& args) {
    std::string snapshot_dir;
    std::string canaries_file;
    std::optional<double> max_exposure;
    std::optional<std::string> json_path;
    std::optional<std::string> md_path;
    bool quiet = false;

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto need_value = [&](const char* flag) -> std::optional<std::string> {
            if (i + 1 >= args.size()) {
                std::fprintf(stderr, "error: %s requires a value\n", flag);
                return std::nullopt;
            }
            return args[++i];
        };
        if (a == "--canaries") {
            auto v = need_value("--canaries");
            if (!v) {
                return kExitUsage;
            }
            canaries_file = *v;
        } else if (a == "--max-exposure") {
            auto v = need_value("--max-exposure");
            if (!v) {
                return kExitUsage;
            }
            auto d = parse_double(*v);
            if (!d || *d < 0.0 || *d > 100.0) {
                std::fprintf(stderr, "error: --max-exposure must be a number in [0, 100]\n");
                return kExitUsage;
            }
            max_exposure = *d;
        } else if (a == "--json") {
            auto v = need_value("--json");
            if (!v) {
                return kExitUsage;
            }
            json_path = *v;
        } else if (a == "--md") {
            auto v = need_value("--md");
            if (!v) {
                return kExitUsage;
            }
            md_path = *v;
        } else if (a == "--quiet" || a == "-q") {
            quiet = true;
        } else if (!a.empty() && a[0] == '-') {
            std::fprintf(stderr, "error: unknown option '%s'\n", a.c_str());
            return kExitUsage;
        } else if (snapshot_dir.empty()) {
            snapshot_dir = a;
        } else {
            std::fprintf(stderr, "error: unexpected argument '%s'\n", a.c_str());
            return kExitUsage;
        }
    }

    if (snapshot_dir.empty()) {
        std::fprintf(stderr, "error: analyze requires a <snapshot-dir> (try --help)\n");
        return kExitUsage;
    }

    AnalyzeOptions opts;
    opts.snapshot_dir = snapshot_dir;
    opts.write_rebuilt = true;
    if (!canaries_file.empty()) {
        auto c = load_canaries(canaries_file);
        if (!c) {
            std::fprintf(stderr, "error: cannot read canaries file '%s'\n", canaries_file.c_str());
            return kExitUsage;
        }
        opts.canaries = std::move(*c);
    }

    auto loaded = load_snapshot(snapshot_dir);
    if (!loaded) {
        std::fprintf(stderr, "error: %s: %s\n", status_name(loaded.status()),
                     loaded.message().c_str());
        return kExitUsage;
    }
    const Snapshot& snap = loaded.value();

    const AnalysisReport report = run_battery(snap, opts);

    ConsoleOptions console;
    console.quiet = quiet;
    console.color = !quiet && stdout_is_tty() && std::getenv("NO_COLOR") == nullptr;
    std::fputs(report_to_console(snap, report, max_exposure, console).c_str(), stdout);

    // Report files: explicit paths override the defaults inside the snapshot dir.
    const std::filesystem::path dir(snapshot_dir);
    const std::filesystem::path out_json =
        json_path ? std::filesystem::path(*json_path) : dir / "report.json";
    const std::filesystem::path out_md =
        md_path ? std::filesystem::path(*md_path) : dir / "report.md";

    const std::string json_text = report_to_json(snap, report, max_exposure).dump(2) + "\n";
    if (!write_text(out_json, json_text)) {
        std::fprintf(stderr, "error: cannot write JSON report to '%s'\n",
                     out_json.string().c_str());
        return kExitUsage;
    }
    if (!write_text(out_md, report_to_markdown(snap, report, max_exposure))) {
        std::fprintf(stderr, "error: cannot write Markdown report to '%s'\n",
                     out_md.string().c_str());
        return kExitUsage;
    }

    if (max_exposure && report.overall_exposure > *max_exposure) {
        return kExitOverThreshold;
    }
    return kExitOk;
}

} // namespace dumpscore::cli
