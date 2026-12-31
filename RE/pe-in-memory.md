# PE: on-disk vs in-memory layout

**Question.** When a dumper reads a module out of a frozen process and we parse
those bytes, what do the offsets mean, and how do they differ from the file on
disk?

## The key difference
- **On disk**, a section's bytes live at its `PointerToRawData` (file offset),
  padded to `FileAlignment` (commonly 0x200).
- **In memory**, the loader maps each section at its `VirtualAddress` (an RVA
  from the image base), padded to `SectionAlignment` (commonly 0x1000, a page).
  So the mapped image is addressed by **RVA**: byte at RVA `r` is at
  `image_base + r`, and in a dump assembled relative to the image base it is at
  offset `r` in the buffer.

`dumpscore`'s PE parser (`src/core/pe.cpp`) parses the **in-memory** form:
offsets into the `ByteView` it is given are RVAs. `Snapshot::assemble_target_image`
builds that buffer by placing each `image`-type region at `region.base -
image_base`, zero-filling gaps.

## Structures and offsets we parse (PE32+ / x86-64)
Little-endian throughout. Verified against the Microsoft PE/COFF spec and
`winnt.h` struct layouts.

- DOS header: `e_magic` = `MZ` (0x5A4D) at 0; `e_lfanew` (u32) at **0x3C**.
- At `e_lfanew`: `Signature` = `PE\0\0` (0x00004550, u32).
- `IMAGE_FILE_HEADER` at `e_lfanew + 4` (20 bytes):
  - `Machine` u16 +0  (AMD64 = 0x8664)
  - `NumberOfSections` u16 +2
  - `SizeOfOptionalHeader` u16 +16
  - `Characteristics` u16 +18
- `IMAGE_OPTIONAL_HEADER64` at `e_lfanew + 24`:
  - `Magic` u16 +0  (PE32+ = 0x20B)
  - `AddressOfEntryPoint` u32 +16
  - `ImageBase` u64 +24
  - `SectionAlignment` u32 +32, `FileAlignment` u32 +36
  - `SizeOfImage` u32 +56, `SizeOfHeaders` u32 +60
  - `NumberOfRvaAndSizes` u32 +108
  - `DataDirectory[]` at +112, 16 entries of `{VirtualAddress u32, Size u32}`
    (8 bytes each). Index 0 = export, 1 = import, 5 = base reloc, 12 = IAT.
- Section table at `optional_header_start + SizeOfOptionalHeader`. Each
  `IMAGE_SECTION_HEADER` is 40 bytes:
  - `Name[8]` +0
  - `VirtualSize` u32 +8, `VirtualAddress` u32 +12
  - `SizeOfRawData` u32 +16, `PointerToRawData` u32 +20
  - `Characteristics` u32 +36 (MEM_EXECUTE 0x20000000, MEM_READ 0x40000000,
    MEM_WRITE 0x80000000)

## What a dumper sees - and what T1 scores
In a freshly mapped module, the header page is intact and parses cleanly, which
is exactly why reconstruction is easy. T1 scores how much of this survived:
DOS magic, PE signature, PE32+ magic, a complete section table, a sane
`SizeOfImage`, and an entry point that lands inside a section. A build that
zeroes/garbles its headers after load (anti-dump) drops this score.

## Coverage
- The parser round-trips a synthetic PE32+ image built byte by byte
  (`tests/fixtures_lib.cpp`), and survives truncation/garbage fuzzing under
  ASan+UBSan.
- It is defensive on exotic-but-legal images (huge `NumberOfRvaAndSizes`,
  unusual `SectionAlignment`, forwarded exports): bounds-checked, with a capped
  section count.
