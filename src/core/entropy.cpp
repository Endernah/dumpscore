// SPDX-License-Identifier: MIT
#include "dumpscore/entropy.h"

#include <array>
#include <cmath>

namespace dumpscore {

double shannon_entropy(ByteView bytes) {
    if (bytes.empty()) {
        return 0.0;
    }
    std::array<uint64_t, 256> counts{};
    const uint8_t* p = bytes.data();
    const size_t n = bytes.size();
    for (size_t i = 0; i < n; ++i) {
        ++counts[p[i]];
    }
    const double total = static_cast<double>(n);
    double entropy = 0.0;
    for (uint64_t c : counts) {
        if (c == 0) {
            continue;
        }
        const double p_i = static_cast<double>(c) / total;
        entropy -= p_i * std::log2(p_i);
    }
    return entropy;
}

} // namespace dumpscore
