// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_DISASM_H
#define DUMPSCORE_DISASM_H

#include <cstddef>

#include "dumpscore/span.h"

namespace dumpscore {

/// Statistics from linearly decoding a byte range as x86-64.
struct DisasmStats {
    size_t bytes = 0;              // total input bytes
    size_t valid_instructions = 0; // successful decodes
    size_t invalid_bytes = 0;      // bytes skipped past failed decodes
    size_t int3_count = 0;         // 0xCC (int3 padding / breakpoints)
    size_t decoded_bytes = 0;      // bytes consumed by valid instructions
    double avg_instruction_length = 0.0;

    /// Fraction [0,1] of bytes that belong to a plausible instruction stream:
    /// decoded_bytes / bytes, with an empty range scoring 0.
    double code_fraction() const;
};

/// Linearly decode `bytes` as x86-64 long mode from offset 0. On a failed
/// decode, advance by one byte and resynchronise. This mirrors the naive linear
/// sweep a dumper runs over plaintext code; it is intentionally not a
/// control-flow-aware disassembler.
DisasmStats linear_decode_x64(ByteView bytes);

/// Per-page classification used by T2 (plaintext_code).
enum class PageClass { PlaintextCode, EncryptedOrPacked, Data };

const char* page_class_name(PageClass c);

/// Classify one page from its entropy (bits/byte) and decode statistics.
/// Thresholds and their false-positive behaviour are in RE/plaintext-detection.md.
PageClass classify_page(double entropy, const DisasmStats& stats);

} // namespace dumpscore

#endif // DUMPSCORE_DISASM_H
