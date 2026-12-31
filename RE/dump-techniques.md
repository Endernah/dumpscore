# Dump / reconstruction techniques the battery models

Each technique models one step of the dump-and-rebuild workflow (see
`docs/THREAT_MODEL.md`) and reports how much that step would succeed against the
snapshot in hand. All are read-only measurements; none executes code.

## T1 header_residue
- **Models:** header fixup (workflow step 4). To turn a dump into a file you
  need valid PE headers. If the mapped headers are intact, this is free.
- **Mirrors:** opening the dump in PE-bear / CFF Explorer and seeing it parse.
- **Method:** assemble the image from `image`-type regions, parse it as an
  in-memory PE, and score surviving structure (MZ, PE sig, PE32+, complete
  section table, sane `SizeOfImage`, entry point in a section).
- **Proves:** whether an anti-dump trick that scrambles headers post-load is
  actually working.

## T2 plaintext_code
- **Models:** reading real instructions straight out of the dump (steps 3/5).
- **Mirrors:** running a linear-sweep disassembler over the executable pages.
- **Method:** per 4 KiB page, combine Shannon entropy with a Zydis linear-decode
  density heuristic to classify plaintext-code / encrypted-or-packed / data;
  exposure = percent of executable bytes that are plaintext code. Details in
  `RE/plaintext-detection.md`.
- **Proves:** whether packing/encryption actually keeps code out of the clear in
  memory at the captured moment.

## T3 iat_reconstructability
- **Models:** rebuilding the import table (step 4). Once mapped, the IAT holds
  resolved function pointers; an attacker maps each back to `module!export`.
- **Mirrors:** Scylla / ImpREC "IAT autosearch + get imports".
- **Method:** find thunks via the PE import directory if present, else scan
  writable regions for runs of pointers landing in other modules' ranges;
  resolve each against that module's exports (exact `base+rva`), or count the
  weaker "points into a module" signal when no export list is available.
  exposure = fraction resolvable.
- **Proves:** whether IAT obfuscation / import hiding defeats a naive rebuild.

## T4 rebuild_feasibility
- **Models:** the virtual→file rebuild (step 4) end to end.
- **Mirrors:** a "dump + fix dump" to a loadable file (Scylla-style).
- **Method:** reconstruct a file-aligned PE (raw offset = RVA, FileAlignment =
  SectionAlignment, patch section headers), **re-parse it**, and score
  structural validity (reparse, complete/non-overlapping/in-bounds sections,
  entry in a section, consistent data directories, SizeOfImage covers sections).
  The rebuilt file is written for inspection and **never executed**.
- **Proves:** whether the dumped image is close enough to a valid file that the
  rebuild is trivial.

## T5 secret_residue
- **Models:** looting secrets / stripping protection that relies on in-memory
  key material (step 5).
- **Mirrors:** a `strings` / hex-grep sweep of the dump for known values.
- **Method:** search every region for each `--canaries` entry as raw/utf8,
  utf16le, and decoded hex. Any hit = exposure 100 (and it forces the overall to
  100). With no canaries, an advisory count of high-entropy constants in
  non-code memory, carried at a weight too small to dominate.
- **Proves:** whether a secret that must never appear in a dump actually appears.

## T6 entry_timing
- **Models:** capturing before the entry point / OEP runs (step 1) - the worst
  case, because no unpacking/decryption stub has executed yet.
- **Mirrors:** a loader-breakpoint dump taken before the module's entry point.
- **Method:** only when `captured_before_entry` is true, reuse the T2 classifier
  to report whether r-x regions were ALREADY plaintext at that moment. Skipped
  otherwise.
- **Proves:** that "we decrypt at runtime" is worthless if the attacker simply
  dumps before that runtime code gets to run.
