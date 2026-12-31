# Snapshot format

The snapshot is the single contract between `acquire` (which produces it, on
Windows) and `analyze` (which consumes it, anywhere). `analyze` depends ONLY on
this format and never on Windows, so tests synthesize snapshots directly and the
whole analyze pipeline is exercised on any OS with zero Windows involvement.

## Directory layout

```
<snapshot-dir>/
  manifest.json            required (primary path)
  regions/<hex-addr>.bin   raw bytes of each committed region
  minidump.dmp             optional, written by `acquire --minidump`
  rebuilt/<module>.rebuilt.bin   written by analyze (T4); never executed
  report.json / report.md  written by analyze
```

If `manifest.json` is absent but a `*.dmp` minidump is present, `analyze` falls
back to the portable minidump reader (see `RE/minidump-format.md`) and builds the
same in-memory model from it.

## manifest.json

```json
{
  "format_version": "1.0",
  "created_utc": "2026-01-01T00:00:00Z",
  "acquirer": "dumpscore/0.1.0 or 'synthetic'",
  "target": {
    "module_name": "app.exe",
    "module_path": "C:\\app\\app.exe",
    "image_base": "0x140000000",
    "image_size": 16384,
    "suspended": true,
    "captured_before_entry": false
  },
  "modules": [
    {
      "name": "fakelib.dll",
      "path": "C:\\Windows\\System32\\fakelib.dll",
      "base": "0x7ff000000000",
      "size": 1048576,
      "exports": [ { "name": "ExitProcess", "rva": "0x1000" } ]
    }
  ],
  "regions": [
    {
      "base": "0x140000000",
      "size": 4096,
      "protect": "r",
      "state": "commit",
      "type": "image",
      "file": "regions/140000000.bin"
    }
  ]
}
```

### Field rules

- **Addresses are strings** (`"0x…"`) to stay 64-bit-safe in JSON, which has no
  native 64-bit integer. **Sizes are JSON numbers.** The loader accepts either
  form for any numeric field defensively.
- `format_version` is `MAJOR.MINOR`. A manifest whose **major** version differs
  from the build's (`1`) is **rejected**. Minor bumps are backward-compatible
  additions.
- `protect` is a free-form string; the loader reads the letters `r`, `w`, `x`
  (case-insensitive) and ignores the rest. `"rx"`, `"r-x"`, `"READ|EXECUTE"` all
  parse to read+execute.
- `type` is one of `image`, `private`, `mapped` (others → `unknown`). Only
  `image` regions are assembled into the target PE image for T1/T3/T4.
- `exports` is best-effort and may be empty; `acquire` fills it from the mapped
  export directory when it can.
- `file` must be a **relative path inside the snapshot directory**. The loader
  rejects absolute paths and any path that escapes the directory
  (path-traversal guard). A missing or short backing file is tolerated: the
  region keeps its declared `size` but carries only the bytes that were
  captured.

### Reserved / informational

- `created_utc` is informational only and never feeds a scored field, so reports
  stay deterministic.
- Unknown keys are ignored (forward-compatible).
