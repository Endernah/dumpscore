# Contributing to dumpscore

## Project
dumpscore is an offline, MIT-licensed, defensive tool that measures how exposed
a binary is to memory-dump reconstruction - how easily someone who freezes a
process and dumps its memory could rebuild a working, security-stripped copy. It
has two subcommands: `acquire` (Windows-only capture) and `analyze` (portable
scoring). It only measures; it never protects, packs, injects, or runs captured
code, and it makes no network connection.

## Git workflow
- Work lands on `main` by direct commit; this project does not use pull
  requests. Don't force-push shared history. A feature branch is optional.
- At the end of a completed unit of work: commit and push `main`.

## Build before committing code
- A commit that touches a build input (CMake, `src/**`, `include/**`,
  `tests/**`, presets) must first configure, build warnings-as-errors clean
  (exit 0, artifact produced), and pass the full suite (`ctest` green). Never
  push a red tree.
- Read the whole build/test output and the exit code - not just a grep for
  "error" - and confirm the binary and tests actually ran.
- Commits that touch only `**.md`, `RE/**`, `docs/**`, `.gitignore`,
  `.clang-format`, or `LICENSE` need no build. The CI path filters match this.

## Code conventions
- C++17. RAII, no owning raw pointers, no UB.
- The portable core (`src/core`, `include`) never references a Win32 symbol;
  OS-specific code lives under `src/platform/<os>` and is excluded via CMake.
- The core returns errors (`Result<T>` / `Status` / `std::optional`); exceptions
  do not cross the CLI boundary, and there is no OS API in the core.
- Never execute, load, or map captured or rebuilt bytes.
- Treat every offset/length from a snapshot as hostile; read bytes only through
  `ByteView`. Every new parser gets a fuzz/truncation test.
- Run `clang-format` (config in `.clang-format`) over changed sources; CI
  enforces it.
- Research, binary-format quirks, technique rationale, and design decisions go
  in `RE/<topic>.md`.

## Adding a technique
Add `src/core/techniques/tN_name.cpp`, declare its `make_*()` in
`include/dumpscore/technique.h`, register it in `make_default_battery()`
(`src/core/registry.cpp`), document it in `docs/REPORT.md`, and give it a
fixture-backed test in `tests/`. A technique returns a `TechniqueResult` and
never throws; if it cannot run it sets `skipped = true` with a clear summary.
Exposure is 0..100 where higher means more exposed.

## Renaming the tool
The product name lives in exactly one place: `DUMPSCORE_PROJECT_NAME` in the
top-level `CMakeLists.txt`. It flows to the generated
`include/dumpscore/version.h` and from there to the binary name and all
user-facing text. Rename it in that one line.

## Changelog (when writing one)
Use only `Added:` / `Fixed:` / `Removed:` headings, one short user-facing line
each; drop empty headings.
