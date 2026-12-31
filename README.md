# dumpscore

**Measure how much your own binary leaks when its process memory is dumped.**

`dumpscore` is a defensive, self-applied measurement tool. You run it on **your
own** process, on **your own** machine, to see how easily an attacker who freezes
the process and dumps its memory could reconstruct a working, security-stripped
copy of your binary. It does **not** protect your binary - it **scores** how
exposed it is, so you can see what leaks, gate it in CI, and track regressions.

Think of it as the "anti-cheat test suite" equivalent for memory dumping.

> It is MIT-licensed, fully offline (no network, no telemetry, no auto-update),
> and it **never executes, loads, or maps captured or rebuilt code**.

## What it is not

`dumpscore` is **not**, and must never be documented as, a tool for evading
antivirus/EDR, attacking other processes, or hiding malware. It adds no
protection, packing, obfuscation, or anti-debug features. `acquire` only ever
operates on a PID you own and debug on your own machine; `analyze` only ever
reads a snapshot you captured. See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## How it works

Two subcommands, one snapshot format between them:

- **`acquire`** (Windows only) freezes and reads your process and writes a
  [snapshot](docs/SNAPSHOT.md) (a manifest + raw region bytes, optionally a
  minidump).
- **`analyze`** (portable - Linux/macOS/Windows) scores that snapshot with a
  battery of techniques, each modelling one step an attacker would take.

```
acquire  ──writes──▶  snapshot dir  ──reads──▶  analyze  ──▶  report.json / report.md / console
(Windows)             (the contract)            (anywhere)
```

Because `analyze` depends only on the snapshot format, the entire scoring
pipeline is testable on any OS with no Windows involved.

### The technique battery

| ID | Technique | Measures |
|----|-----------|----------|
| T1 | header_residue | how intact the PE headers are |
| T2 | plaintext_code | how much executable memory is plaintext (vs packed/encrypted) |
| T3 | iat_reconstructability | how reconstructable the import table is |
| T4 | rebuild_feasibility | whether a loadable file can be rebuilt from the dump |
| T5 | secret_residue | whether secrets (your `--canaries`) appear in the clear |
| T6 | entry_timing | whether code was already plaintext *before* the entry point ran |

Exposure is **0-100, higher = worse**. The overall score and formula are in
[`docs/REPORT.md`](docs/REPORT.md).

## Build

Requires a C++17 compiler and CMake ≥ 3.20. The **first** configure fetches two
pinned, MIT-licensed dependencies from GitHub ([Zydis](https://github.com/zyantific/zydis)
for disassembly, [nlohmann/json](https://github.com/nlohmann/json)); after that
the build is offline.

```sh
cmake --preset ninja-release
cmake --build --preset ninja-release
ctest --preset ninja-release            # run the test suite
```

The binary is `build/ninja-release/dumpscore`. Visual Studio 2022 presets
(`x64-release`, `x64-debug`) are also provided for Windows.

## Use

```sh
# score a captured snapshot
dumpscore analyze ./snap

# gate it in CI: exit 2 if overall exposure exceeds 60
dumpscore analyze ./snap --max-exposure 60

# check that a secret never appears in the dump
dumpscore analyze ./snap --canaries secrets.txt

# machine-readable output
dumpscore analyze ./snap --json report.json --md report.md --quiet
```

On Windows, capture first:

```bat
dumpscore acquire --pid <PID> --module auto --suspend --minidump --out C:\tmp\snap
dumpscore analyze C:\tmp\snap --max-exposure 60
```

Exit codes: `0` ok / under threshold · `1` usage or I/O error · `2` over
`--max-exposure`.

## Testing

- **Linux (CI):** the whole portable core and CLI build warnings-as-errors
  clean and the full `ctest` suite passes - synthetic leaky/sealed/partial
  snapshots, parser fuzzing, and (locally) a clean AddressSanitizer + UBSan run.
- **Windows (CI):** the full project, including the `acquire` backend, builds
  under MSVC `/W4 /WX` and the `ctest` suite passes. `acquire` is excluded from
  the portable build by CMake; its Windows build and capture commands are in
  [`RE/acquire-windows.md`](RE/acquire-windows.md).
- The T2 entropy/density thresholds are hand-tuned heuristics
  ([`RE/plaintext-detection.md`](RE/plaintext-detection.md)).

## Layout

```
include/dumpscore/   public headers (version.h is generated)
src/core/            portable library: parsers, techniques, report
src/cli/             the dumpscore command
src/platform/windows acquire backend (Windows-only, excluded from portable build)
tests/               hand-rolled test harness + fixture generator
docs/                snapshot format, report schema, threat model, roadmap
RE/                  research notes and the decisions log
```

## License

MIT - see [`LICENSE`](LICENSE).
