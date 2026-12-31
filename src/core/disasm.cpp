// SPDX-License-Identifier: MIT
#include "dumpscore/disasm.h"

#include <Zydis/Zydis.h>

namespace dumpscore {

double DisasmStats::code_fraction() const {
    if (bytes == 0) {
        return 0.0;
    }
    return static_cast<double>(decoded_bytes) / static_cast<double>(bytes);
}

DisasmStats linear_decode_x64(ByteView bytes) {
    DisasmStats st;
    st.bytes = bytes.size();
    if (bytes.empty()) {
        return st;
    }

    ZydisDecoder decoder;
    if (!ZYAN_SUCCESS(
            ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
        return st;
    }

    const uint8_t* data = bytes.data();
    size_t off = 0;
    size_t total_len = 0;
    while (off < st.bytes) {
        ZydisDecodedInstruction instr;
        const ZyanStatus status =
            ZydisDecoderDecodeInstruction(&decoder, nullptr, data + off, st.bytes - off, &instr);
        if (ZYAN_SUCCESS(status)) {
            ++st.valid_instructions;
            st.decoded_bytes += instr.length;
            total_len += instr.length;
            if (data[off] == 0xCC) { // int3 padding / breakpoints
                ++st.int3_count;
            }
            off += instr.length ? instr.length : 1;
        } else {
            ++st.invalid_bytes;
            off += 1;
        }
    }
    if (st.valid_instructions != 0) {
        st.avg_instruction_length =
            static_cast<double>(total_len) / static_cast<double>(st.valid_instructions);
    }
    return st;
}

const char* page_class_name(PageClass c) {
    switch (c) {
    case PageClass::PlaintextCode:
        return "plaintext-code";
    case PageClass::EncryptedOrPacked:
        return "encrypted-or-packed";
    case PageClass::Data:
        return "data";
    }
    return "unknown";
}

PageClass classify_page(double entropy, const DisasmStats& stats) {
    // Thresholds are documented in RE/plaintext-detection.md. The intent:
    //   * high entropy  -> packed/encrypted (ciphertext looks random)
    //   * moderate entropy + dense valid decode + sane instruction length,
    //     not dominated by 0xCC padding -> plaintext machine code
    //   * everything else (low-entropy padding, strings, tables) -> data
    if (stats.bytes == 0) {
        return PageClass::Data;
    }

    constexpr double kEncryptedEntropy = 7.2;
    if (entropy >= kEncryptedEntropy) {
        return PageClass::EncryptedOrPacked;
    }

    const double cf = stats.code_fraction();
    const double int3_ratio =
        stats.valid_instructions
            ? static_cast<double>(stats.int3_count) / static_cast<double>(stats.valid_instructions)
            : 1.0;

    const bool dense = cf >= 0.90;
    const bool sane_len =
        stats.avg_instruction_length >= 2.0 && stats.avg_instruction_length <= 8.0;
    const bool has_body = stats.valid_instructions >= 16;
    const bool not_padding = entropy >= 5.0 && int3_ratio < 0.5;

    if (dense && sane_len && has_body && not_padding) {
        return PageClass::PlaintextCode;
    }
    return PageClass::Data;
}

} // namespace dumpscore
