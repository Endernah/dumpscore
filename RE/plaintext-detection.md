# Plaintext-code detection: entropy + instruction density

**Question.** Per 4 KiB page of executable memory, is it plaintext machine code,
encrypted/packed, or data? T2 and T6 depend on this.

## Signals
1. **Shannon entropy** (bits/byte, 0..8). Separates random-looking data from
   structured data:
   - encrypted/compressed/packed ≈ 7.5-8.0 (ciphertext looks uniform),
   - typical x86-64 code ≈ 5.5-6.5 (opcodes repeat; immediates vary),
   - zero/`0xCC` padding ≈ 0, ASCII tables low.
2. **Linear-sweep decode density** (Zydis, long-64). Decode from offset 0; on a
   failed decode advance one byte and resync (what a naive dumper does). Track
   `code_fraction = decoded_bytes / bytes`, average instruction length, and the
   `0xCC` (int3) ratio.

Entropy alone is not enough: random bytes also *decode* densely because x86 is a
dense encoding - almost any byte sequence decodes as *some* instruction. And
density alone is not enough: a page of `0x00` decodes as a wall of
`add [rax], al` (density ~1.0) and a page of `0xCC` decodes as a wall of `int3`.
Combining the two, plus guards, separates the three classes.

## Thresholds (`classify_page` in `src/core/disasm.cpp`)
- `entropy >= 7.2` → **encrypted-or-packed**.
- else plaintext-code requires ALL of:
  - `code_fraction >= 0.90` (dense valid decode),
  - `2.0 <= avg_instruction_length <= 8.0` (real x86-64 averages ~3-4; rejects
    degenerate 1-byte-filler streams at the low end),
  - `valid_instructions >= 16` (a page must have a body),
  - `entropy >= 5.0` and `int3_ratio < 0.5` (rejects zero/`0xCC` padding, whose
    entropy is ~0 and/or which is dominated by int3).
- else → **data**.

## False-positive / false-negative notes
- `0x00` padding: density ~1.0, avg length ~2.0, but entropy 0 → excluded by the
  `entropy >= 5.0` guard. ✔ verified in unit tests.
- `0xCC` padding: entropy 0 and int3-dominated → data. ✔ verified.
- Uniform random: entropy ~8 → encrypted-or-packed. ✔ verified.
- Real code lightly obfuscated to entropy ≥ 7.2 would be misread as
  encrypted - acceptable: from a dumper's view it is no longer trivially
  plaintext.
- A page that is ~half code, ~half jump-table could land as data (density/entropy
  borderline). T2 scores per-page and reports the fraction, so one ambiguous
  page barely moves the number.

## Calibration
- The three synthetic classes (crafted valid x86-64 stream, uniform random,
  zero/`0xCC` padding) classify as intended. On the synthetic code page,
  measured entropy ≈ 6.21, code_fraction ≈ 0.999, avg length ≈ 2.5 - comfortably
  inside the plaintext band.
- The exact constants (7.2, 0.90, 5.0, the [2,8] length window, the
  16-instruction floor, 0.5 int3 ratio) are hand-tuned from general knowledge of
  x86 entropy/encoding. Treat T2's absolute number as indicative, and watch the
  per-page `entropy_histogram` in `details` rather than a single threshold.
