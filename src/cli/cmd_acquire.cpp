// SPDX-License-Identifier: MIT
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "dumpscore/acquire.h"

#include "cli.h"

namespace dumpscore::cli {

int run_acquire(const std::vector<std::string>& args) {
    AcquireOptions opts;
    bool have_pid = false;

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto value = [&](const char* flag) -> const std::string* {
            if (i + 1 >= args.size()) {
                std::fprintf(stderr, "error: %s requires a value\n", flag);
                return nullptr;
            }
            return &args[++i];
        };
        if (a == "--pid") {
            const std::string* v = value("--pid");
            if (!v) {
                return kExitUsage;
            }
            opts.pid = static_cast<uint32_t>(std::strtoul(v->c_str(), nullptr, 10));
            have_pid = true;
        } else if (a == "--module") {
            const std::string* v = value("--module");
            if (!v) {
                return kExitUsage;
            }
            opts.module = *v;
        } else if (a == "--suspend") {
            opts.suspend = true;
        } else if (a == "--minidump") {
            opts.minidump = true;
        } else if (a == "--out") {
            const std::string* v = value("--out");
            if (!v) {
                return kExitUsage;
            }
            opts.out = *v;
        } else {
            std::fprintf(stderr, "error: unknown acquire option '%s'\n", a.c_str());
            return kExitUsage;
        }
    }

#ifdef _WIN32
    if (!have_pid || opts.pid == 0) {
        std::fprintf(stderr, "error: acquire requires --pid <N>\n");
        return kExitUsage;
    }
    if (opts.out.empty()) {
        std::fprintf(stderr, "error: acquire requires --out <dir>\n");
        return kExitUsage;
    }
    std::string err;
    const Status st = acquire_windows(opts, err);
    if (st != Status::Ok) {
        std::fprintf(stderr, "error: acquire failed (%s): %s\n", status_name(st), err.c_str());
        return kExitUsage;
    }
    std::printf("acquired snapshot to %s\n", opts.out.string().c_str());
    return kExitOk;
#else
    (void) have_pid;
    std::fprintf(stderr, "error: acquire is only available on Windows.\n"
                         "       This portable build can only 'analyze' snapshots. Capture a\n"
                         "       snapshot on a Windows host (dumpscore acquire ...), then run\n"
                         "       'dumpscore analyze <snapshot-dir>' here or anywhere.\n");
    return kExitUsage;
#endif
}

} // namespace dumpscore::cli
