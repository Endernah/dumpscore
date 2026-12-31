// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_ACQUIRE_H
#define DUMPSCORE_ACQUIRE_H

#include <cstdint>
#include <filesystem>
#include <string>

#include "dumpscore/result.h"

namespace dumpscore {

/// Options for `dumpscore acquire`. acquire is a defensive, self-applied
/// capture that operates on a PID the user owns and debugs on their own machine.
struct AcquireOptions {
    uint32_t pid = 0;
    std::string module = "auto"; // "auto" = main module, else match by name
    bool suspend = false;        // freeze the process during capture
    bool minidump = false;       // also emit a MiniDumpWriteDump
    std::filesystem::path out;   // output snapshot directory
};

/// The Windows capture entry point. Implemented ONLY in
/// src/platform/windows/acquire_win.cpp, which is compiled on Windows alone and
/// excluded from the portable build via CMake. The declaration is guarded so the
/// portable CLI never references the symbol.
#ifdef _WIN32
Status acquire_windows(const AcquireOptions& opts, std::string& error_out);
#endif

} // namespace dumpscore

#endif // DUMPSCORE_ACQUIRE_H
