# acquire (Windows) - design and build/run reference

`acquire` is the only non-portable part of dumpscore. It captures a snapshot of
a process the user owns, in the format `analyze` consumes (`docs/SNAPSHOT.md`).

## Design (`src/platform/windows/acquire_win.cpp`)
- `OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, …)`.
- Enumerate modules with Toolhelp (`CreateToolhelp32Snapshot` +
  `Module32FirstW/NextW`): base, size, path, name. No psapi dependency.
- Pick the target: `--module auto` = the first (main) module; else match by name
  case-insensitively.
- `--suspend`: enumerate threads (`TH32CS_SNAPTHREAD`), `OpenThread` +
  `SuspendThread` each thread of the PID; resume them all after capture. Models
  the attacker's "freeze". (We suspend threads rather than use any undocumented
  whole-process suspend.)
- Walk the target module's address range with `VirtualQueryEx`; for each
  committed, non-guard, non-no-access region, `ReadProcessMemory` the bytes and
  write `regions/<hex>.bin`. Record base/size/protect/state/type in the manifest.
- Exports: best-effort parse of each module's mapped export directory
  (`ReadProcessMemory` of the PE headers + export table) to fill
  `modules[].exports`, which strengthens T3.
- `--minidump`: also `MiniDumpWriteDump` with
  `MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo | MiniDumpWithHandleData`
  to `minidump.dmp` (links `dbghelp`). Full memory info is requested so the
  minidump alone carries region protection (see `RE/minidump-format.md`).
- `captured_before_entry` is always written `false` in v1; the on-load trigger
  that would make it `true` is a roadmap item (`docs/ROADMAP.md`).

## Build status
`acquire_win.cpp` is excluded from the portable build (CMake `if(WIN32)` +
`#if defined(_WIN32)`), so the Linux build exercises none of it. The Windows CI
job builds the whole project - the `acquire` backend included - under MSVC
`/W4 /WX`. The commands below build and run `acquire` on Windows.

### Build on Win64 (Visual Studio 2022 + CMake)
```bat
:: from the repo root, in a "x64 Native Tools Command Prompt for VS 2022"
cmake --preset x64-release
cmake --build --preset x64-release
:: binary: build\x64-release\Release\dumpscore.exe
```
(Or the Ninja path, from the same VS prompt so `cl.exe` is in PATH:)
```bat
cmake --preset ninja-release
cmake --build --preset ninja-release
ctest --preset ninja-release
```
The build is warnings-as-errors clean (`/W4 /WX`) in CI; if a local toolchain
flags anything, fix it.

### Live capture + analyze
```bat
:: pick a process you own, e.g. a toy app you built; get its PID from Task Manager
dumpscore.exe acquire --pid <PID> --module auto --suspend --minidump --out C:\tmp\snap
dumpscore.exe analyze C:\tmp\snap --max-exposure 60
:: cross-check: analyze the directory with ONLY the minidump
mkdir C:\tmp\snap_dmp & copy C:\tmp\snap\minidump.dmp C:\tmp\snap_dmp\
dumpscore.exe analyze C:\tmp\snap_dmp
```
Then compare the two reports: the manifest-based and minidump-based snapshots of
the same process should score in the same ballpark. Record any findings or fixes
here.

### Notes / gotchas
- Reading a 64-bit target requires a 64-bit `dumpscore.exe`; the presets build
  x64.
- Some targets need elevation or matching integrity level to open; run from an
  admin prompt if `OpenProcess` fails.
- `--suspend` suspends/resumes by thread id; a thread created mid-capture is not
  suspended (acceptable for a self-owned target).
