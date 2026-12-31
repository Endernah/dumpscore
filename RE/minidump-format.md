# Minidump: the subset dumpscore parses

**Question.** `acquire --minidump` can write a Windows minidump, and a user may
point `analyze` at a directory that only contains a `.dmp`. What is the minimal
subset we must parse, by hand, with no dbghelp, to build a `Snapshot`?

**Answer.** Header → stream directory → (module list, memory list / memory64
list, memory-info list). Implemented in `src/core/minidump.cpp`, fully portable
and bounds-checked. Offsets below are little-endian and verified against
`minidumpapiset.h` struct layouts.

## Header (`MINIDUMP_HEADER`, 32 bytes at offset 0)
- `Signature` u32 +0 = `MDMP` (0x504D444D)
- `Version` u32 +4
- `NumberOfStreams` u32 +8
- `StreamDirectoryRva` u32 +12

## Stream directory (`MINIDUMP_DIRECTORY`, 12 bytes each)
At `StreamDirectoryRva`, `NumberOfStreams` entries of:
- `StreamType` u32 +0
- `Location` = `MINIDUMP_LOCATION_DESCRIPTOR { DataSize u32 +0, Rva u32 +4 }` at +4

Stream types we use: `ModuleListStream` = 4, `MemoryListStream` = 5,
`Memory64ListStream` = 9, `MemoryInfoListStream` = 16.

## Module list (type 4)
- `NumberOfModules` u32, then `MINIDUMP_MODULE` entries of **108 bytes**:
  - `BaseOfImage` u64 +0
  - `SizeOfImage` u32 +8
  - `ModuleNameRva` u32 +20
  - (then `VS_FIXEDFILEINFO` 52 bytes, `CvRecord` 8, `MiscRecord` 8, two
    reserved u64 - not used)
- Module name at `ModuleNameRva` is a `MINIDUMP_STRING`: `Length` u32 (bytes of
  UTF-16, excluding NUL) followed by UTF-16LE code units. We ASCII-fold it.
- Convention: the first module is the main image. We set `target` from it.

## Memory list (type 5)
- `NumberOfMemoryRanges` u32, then `MINIDUMP_MEMORY_DESCRIPTOR` (16 bytes):
  - `StartOfMemoryRange` u64 +0
  - `Memory` = `{ DataSize u32 +0, Rva u32 +4 }` at +8
- Region bytes live at `Rva`.

## Memory64 list (type 9)
- `NumberOfMemoryRanges` u64 +0, `BaseRva` u64 +8, then descriptors (16 bytes):
  `{ StartOfMemoryRange u64, DataSize u64 }`.
- Unlike the classic list, the bytes are **not** per-descriptor; they are one
  contiguous blob starting at `BaseRva`, in descriptor order. We walk a cursor
  from `BaseRva`, adding each `DataSize`.

## Memory info list (type 16) - for protection/type
- Header: `SizeOfHeader` u32 +0, `SizeOfEntry` u32 +4, `NumberOfEntries` u64 +8.
- Entry (`MINIDUMP_MEMORY_INFO`, ≥48 bytes): `BaseAddress` u64 +0,
  `RegionSize` u64 +24, `State` u32 +32, `Protect` u32 +36, `Type` u32 +40.
- We match each memory range's start address to the memory-info region that
  contains it, to recover `protect` (r/w/x from the Windows PAGE_* bits) and
  `type` (MEM_IMAGE/MAPPED/PRIVATE). A plain minidump without this stream yields
  regions with unknown protection - which means T2 (needs r-x) has nothing to
  score, so `acquire --minidump` requests `MiniDumpWithFullMemoryInfo`.

## Coverage
- A synthetic minidump built byte by byte (`build_synthetic_minidump`)
  round-trips - one module named `test.dll`, one `image`/`r-x` region at
  0x400000 - and truncated/garbage inputs fail gracefully under ASan+UBSan.
- Memory64-list handling follows the documented layout and is driven by the
  synthetic fixtures above.
