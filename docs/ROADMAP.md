# Roadmap

v1 is intentionally small: two subcommands, x86-64 PE only, six techniques, no
GUI, no plugin system. Scope that is explicitly deferred:

## Allowed stretch items (after the core is stable)
- **`acquire --trigger on-load`** - capture a pre-entry snapshot by breaking at
  module load / before the entry point runs, so `target.captured_before_entry`
  can be `true` and T6 becomes meaningful on real captures. Currently `acquire`
  always records `captured_before_entry = false`.
- **Multi-snapshot T6 diff** - compare a pre-entry snapshot against a
  post-unpack snapshot of the same module to quantify how much decryption the
  entry stub performs (what was packed before vs plaintext after).

## Deferred (not in v1; listed here instead of being half-built)
- ELF and Mach-O images; x86-32 (`PE32`, not just `PE32+`).
- Control-flow-aware disassembly for T2 (v1 uses a linear sweep on purpose - it
  is what a naive dumper uses).
- Full IAT rebuild that reconstructs the INT / hint-name tables in T4's output
  (v1 preserves the existing directories and validates structure only).
- Relocation application/relaxation analysis as a distinct technique.
- Parsing additional minidump streams (handles, threads, exceptions). v1 reads
  the module list, memory list / memory64 list, and memory-info list.
- A labeled corpus to empirically calibrate the T2 entropy/density thresholds
  (currently tuned by hand; see `RE/plaintext-detection.md`).
- Packaging into a single-file static binary / release artifacts.

Anything beyond the allowed stretch items belongs here first, not in the code.
