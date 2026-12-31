# Design decisions

The reasoning behind the non-obvious choices in this project.

- **Git identity.** Commits are authored as `ender <ender@ethernal.wtf>`.
- **Single name source.** Product name lives only in `DUMPSCORE_PROJECT_NAME`
  (CMakeLists), propagated via generated `version.h` (`kProjectName`/`kVersion`)
  to the binary name and all user-facing text. Target identifiers like
  `dumpscore_core` are code, not the product-name constant.
- **Dependencies pinned.** Zydis `v4.1.1` (commit a2278f1; pulls Zycore 1.5.2 as
  its submodule) and nlohmann/json `v3.11.3` (commit 9cca280), via FetchContent,
  `GIT_SHALLOW`. Nothing else. Warnings-as-errors applied to our targets only.
- **Zydis decode API.** Used `ZydisDecoderDecodeInstruction(decoder, nullptr,
  …)` (v4). `ZYAN_NULL` is `(void*)0` and does not implicitly convert to
  `ZydisDecoderContext*` in C++, so pass `nullptr`.
- **Test framework.** A tiny assert harness (`tests/test_util.h`) keeps the
  "no deps beyond Zydis + nlohmann" rule - no external test framework.
- **Fixtures generated, not committed.** `tests/fixtures_lib.cpp` builds
  snapshots/PE images from byte buffers; `make_fixtures` writes them at
  build/test time. `fixtures/` and emitted report/rebuilt files are gitignored.
- **Minidump as a first-class loader.** `minidump.cpp` is a real portable parser,
  and `load_snapshot` falls back to a `*.dmp` when no `manifest.json` is present,
  so the format is tested and useful rather than vestigial.
- **Report file location.** `analyze` writes `report.json`/`report.md` into the
  snapshot dir by default (co-located with the snapshot), overridable with
  `--json`/`--md`. T4's rebuilt image goes under `<snapshot>/rebuilt/`.
- **Determinism.** No wall-clock timestamp in `report.json`; exposures rounded to
  two decimals. Same snapshot ⇒ byte-identical JSON (asserted in e2e).
- **Scoring weights.** T1-T4 = 1.0 (heavy), T5 = 0.25 and T6 = 0.25 (light).
  Overall = weighted mean over non-skipped techniques; a T5 canary hit forces
  overall to 100. Skipped techniques excluded from the mean.
- **T3 weak-signal discount.** When no module exports are known, "thunk lands in
  a module" is counted at 0.75× (unverified reconstruction) vs an exact export
  match at full weight.
- **classify_page thresholds** chosen by hand (entropy ≥ 7.2 → encrypted;
  plaintext needs entropy ≥ 5.0, code_fraction ≥ 0.90, avg len ∈ [2,8],
  ≥ 16 instructions, int3 ratio < 0.5); see `RE/plaintext-detection.md`.
- **Assembled-image cap.** `assemble_target_image` caps at 256 MiB to bound a
  hostile manifest's `image_size`.
- **Path-traversal guard.** Region `file` paths must be relative and stay inside
  the snapshot dir; absolute or escaping paths are rejected (untrusted manifest).
- **T5 advisory scans non-code only.** The no-canary advisory pass ignores
  executable regions (high entropy there is expected packing, not a secret).
- **acquire scope.** Reads memory + writes a snapshot only; never patches or runs
  the target. `captured_before_entry` always false in v1 (on-load trigger is a
  roadmap item). Exports parsed best-effort from the mapped export directory.
- **Exit codes.** 0 = ok/under-threshold, 1 = usage/IO error, 2 = over
  `--max-exposure`.
- **CI path filters.** `.github/workflows/ci.yml` uses `paths-ignore` for
  doc-only paths, matching the "non-code commits need no build" convention in
  `CONTRIBUTING.md`.
