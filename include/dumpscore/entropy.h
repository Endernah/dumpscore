// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_ENTROPY_H
#define DUMPSCORE_ENTROPY_H

#include "dumpscore/span.h"

namespace dumpscore {

/// Shannon entropy of the byte distribution, in bits per byte.
///
/// Input: an arbitrary byte range. Method: 256-bin histogram, then
/// -sum(p_i * log2(p_i)). Output: a value in [0, 8]; 0 for an empty range or a
/// single repeated byte, ~8 for uniformly random / encrypted data. Used by T2
/// and T6 to separate plaintext code from packed/encrypted pages.
double shannon_entropy(ByteView bytes);

} // namespace dumpscore

#endif // DUMPSCORE_ENTROPY_H
