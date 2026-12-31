// SPDX-License-Identifier: MIT
#include <cstdio>
#include <string>
#include <vector>

#include "dumpscore/version.h"

#include "cli.h"

namespace dumpscore::cli {

void print_version() {
    std::printf("%s %s\n", std::string(kProjectName).c_str(), std::string(kVersion).c_str());
}

void print_help() {
    const std::string name(kProjectName);
    std::printf(
        "%s %s -- measure how much a binary leaks when its process memory is dumped\n"
        "\n"
        "%s is a DEFENSIVE, self-applied measurement tool. You run it on YOUR OWN\n"
        "process, on your own machine, to see how easily an attacker who freezes the\n"
        "process and dumps its memory could rebuild a working, security-stripped copy.\n"
        "It only MEASURES exposure -- it never protects, packs, obfuscates, injects,\n"
        "attacks other processes, or executes captured/rebuilt code. It is fully\n"
        "offline: no network, no telemetry, no auto-update.\n"
        "\n"
        "USAGE\n"
        "  %s <command> [options]\n"
        "\n"
        "COMMANDS\n"
        "  analyze <snapshot-dir>   Score a captured snapshot (portable; the real work).\n"
        "  acquire                  Capture a snapshot of your own process (Windows only).\n"
        "\n"
        "  --help, -h               Show this help.\n"
        "  --version                Show the version.\n"
        "\n"
        "analyze [options] <snapshot-dir>\n"
        "  --canaries <file>        Newline-separated strings/hex that must NOT appear in\n"
        "                           the dump; any plaintext hit is a maximal leak.\n"
        "  --max-exposure <0-100>   CI gate: exit 2 if overall exposure exceeds N.\n"
        "  --json <path>            Write the JSON report here (default: <dir>/report.json).\n"
        "  --md <path>              Write the Markdown report here (default: <dir>/report.md).\n"
        "  --quiet                  Print only the overall score.\n"
        "\n"
        "acquire --pid <N> --out <dir> [options]   (Windows only)\n"
        "  --pid <N>                Target process id (a process you own/debug).\n"
        "  --module <name|auto>     Module to capture (default: auto = main module).\n"
        "  --suspend                Suspend the process during capture (models the freeze).\n"
        "  --minidump               Also write a full minidump alongside the snapshot.\n"
        "  --out <dir>              Output snapshot directory.\n"
        "\n"
        "EXIT CODES\n"
        "  0 success / under threshold    1 usage or I/O error    2 over --max-exposure\n",
        name.c_str(), std::string(kVersion).c_str(), name.c_str(), name.c_str());
}

} // namespace dumpscore::cli

int main(int argc, char** argv) {
    using namespace dumpscore::cli;

    std::vector<std::string> args;
    args.reserve(static_cast<size_t>(argc > 1 ? argc - 1 : 0));
    for (int i = 1; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }

    if (args.empty()) {
        print_help();
        return kExitUsage;
    }

    const std::string& cmd = args.front();
    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        print_help();
        return kExitOk;
    }
    if (cmd == "--version" || cmd == "-V" || cmd == "version") {
        print_version();
        return kExitOk;
    }

    const std::vector<std::string> rest(args.begin() + 1, args.end());
    if (cmd == "analyze") {
        return run_analyze(rest);
    }
    if (cmd == "acquire") {
        return run_acquire(rest);
    }

    std::fprintf(stderr, "error: unknown command '%s' (try --help)\n", cmd.c_str());
    return kExitUsage;
}
