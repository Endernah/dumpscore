# Report format and scoring

`analyze` runs the technique battery and emits three views of the same data: a
console table, `report.json` (stable machine interface), and `report.md`
(human-readable). Exposure is always **0..100 where higher means MORE exposed /
worse** - the binary leaks more when its process memory is dumped.

## Techniques

| ID | Name                    | Weight | What the number means |
|----|-------------------------|-------:|-----------------------|
| T1 | header_residue          |   1.00 | How intact the PE headers are (MZ, PE sig, PE32+, section table, SizeOfImage, entry point in a section). 100 = re-parses as a loadable PE. |
| T2 | plaintext_code          |   1.00 | Percent of executable bytes classified as plaintext machine code (vs encrypted/packed or data), per-4 KiB-page via entropy + a Zydis linear-sweep density heuristic. |
| T3 | iat_reconstructability  |   1.00 | Fraction of discovered import thunks that resolve (to a named export, or - weaker - into a module). 100 = the import table can be rebuilt from the dump. |
| T4 | rebuild_feasibility     |   1.00 | Structural-validity score of a file-aligned PE reconstructed from the mapped image and re-parsed. The rebuilt image is NEVER executed. |
| T5 | secret_residue          |   0.25 | 100 on any `--canaries` plaintext hit (raw/utf16le/hex). With no canaries, an advisory fraction of non-code memory that looks like high-entropy constants. |
| T6 | entry_timing            |   0.25 | If the snapshot was captured before the entry point ran, whether code was ALREADY plaintext then (worst case). Skipped when there is no pre-entry snapshot. |

## Overall exposure

```
overall = ( Σ weight_i · exposure_i  over non-skipped techniques )
          / ( Σ weight_i             over non-skipped techniques )

if any T5 canary hit:  overall = 100
```

- **Skipped techniques are excluded** from both sums (they contribute nothing),
  so e.g. a snapshot with no pre-entry info is not penalised or rewarded for T6.
- **T1-T4 are heavy (1.0).** They are the core reconstruction signals.
- **T5 and T6 are light (0.25)** so the advisory secret-scan and the
  conditional timing check cannot dominate the four core techniques - but a real
  **canary hit overrides upward to 100**, because a plaintext secret in the dump
  is a maximal leak regardless of everything else.
- Exposures are clamped to [0, 100] and rounded to two decimals for determinism.

## report.json schema

```json
{
  "tool": "dumpscore",
  "version": "0.1.0",
  "snapshot_meta": {
    "format_version": "1.0",
    "acquirer": "synthetic",
    "module_count": 2,
    "region_count": 3,
    "target": {
      "module_name": "app.exe",
      "module_path": "C:\\app\\app.exe",
      "image_base": "0x140000000",
      "image_size": 16384,
      "suspended": true,
      "captured_before_entry": false
    }
  },
  "techniques": [
    { "id": "T1", "name": "header_residue", "exposure": 100.0, "weight": 1.0,
      "skipped": false, "summary": "...", "details": { } }
  ],
  "overall_exposure": 100.0,
  "threshold": 40.0,
  "verdict": "fail"
}
```

- `threshold` is the `--max-exposure` value, or `null` when none was given.
- `verdict` is `"pass"` when `overall_exposure <= threshold` (or no threshold),
  else `"fail"`.
- The JSON carries no timestamp: the same snapshot yields byte-identical output.

## Exit codes

| Code | Meaning |
|-----:|---------|
| 0 | success; under threshold, or no threshold set |
| 1 | usage or I/O error (bad args, unreadable snapshot, write failure) |
| 2 | ran fine, but `overall_exposure` exceeded `--max-exposure` (CI gate tripped) |
