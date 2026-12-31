// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_CLI_H
#define DUMPSCORE_CLI_H

#include <string>
#include <vector>

namespace dumpscore::cli {

// Exit codes (documented in README and docs/REPORT.md):
//   0 = success / under threshold / no threshold
//   1 = usage or I/O error
//   2 = analyze ran but overall exposure exceeded --max-exposure
constexpr int kExitOk = 0;
constexpr int kExitUsage = 1;
constexpr int kExitOverThreshold = 2;

int run_analyze(const std::vector<std::string>& args);
int run_acquire(const std::vector<std::string>& args);

void print_help();
void print_version();

} // namespace dumpscore::cli

#endif // DUMPSCORE_CLI_H
