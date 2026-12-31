// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_MINIDUMP_H
#define DUMPSCORE_MINIDUMP_H

#include <filesystem>

#include "dumpscore/result.h"
#include "dumpscore/snapshot.h"
#include "dumpscore/span.h"

namespace dumpscore {

/// Parse the subset of the Windows minidump format dumpscore understands
/// (header, stream directory, module list, memory list / memory64 list) into a
/// Snapshot. Fully portable: parsed by hand with bounds-checked reads, with no
/// dbghelp or Windows headers. Offsets and stream layout are in
/// RE/minidump-format.md. Never throws.
Result<Snapshot> parse_minidump(ByteView data);

/// Convenience wrapper that reads a file from disk and calls parse_minidump.
Result<Snapshot> load_minidump(const std::filesystem::path& path);

} // namespace dumpscore

#endif // DUMPSCORE_MINIDUMP_H
