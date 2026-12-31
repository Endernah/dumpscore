# Threat model

## The attack dumpscore measures

A common crack workflow against a protected binary:

1. **Catch the map.** The attacker catches the exact moment the target module is
   mapped into memory - often BEFORE the module's entry point has run, so any
   self-decryption / unpacking / licensing stub has not yet executed (or, for a
   runtime-unpacked target, just after the original entry point is reached).
2. **Freeze.** They suspend the process so memory stops changing.
3. **Dump.** They dump the module's committed memory to disk.
4. **Rebuild.** They turn the dump back into a valid file: fix the headers,
   translate the virtual (in-memory) section layout back to a file layout,
   rebuild the import table (the in-memory IAT holds resolved pointers that can
   be mapped back to `module!export` names), and apply or relax relocations.
5. **Strip & ship.** They remove the licensing / security checks and
   redistribute a "free", security-stripped copy.

The weak link is that, at the frozen moment, a great deal is sitting in memory
in the clear: intact PE headers, plaintext machine code, a fully resolved import
table, and sometimes secrets (keys, license material).

## What dumpscore does about it

dumpscore does **not** prevent any of this. It **measures** it. Given a captured
snapshot of a process, it scores - per technique - how exposed the binary is, so
a defender can:

- see exactly what leaks (headers? plaintext code? a reconstructable IAT? a
  plaintext secret?),
- gate it in CI (`--max-exposure N` → non-zero exit), and
- track regressions over time with a stable JSON report.

Each technique models one step of the attacker's workflow and reports how much
that step would succeed against *this* snapshot:

| Technique | Models | Mirrors a tool/approach like |
|-----------|--------|------------------------------|
| T1 header_residue | step 4, header fixup | PE-bear / CFF Explorer header inspection |
| T2 plaintext_code | step 3/5, reading real code | a linear-sweep disassembler over the dump |
| T3 iat_reconstructability | step 4, import rebuild | Scylla / ImpREC IAT reconstruction |
| T4 rebuild_feasibility | step 4, virtual→file rebuild | a dump-to-file fixer (e.g. the "dump + fix" in Scylla) |
| T5 secret_residue | step 5, stripping/looting secrets | a `strings`/grep sweep for key material |
| T6 entry_timing | step 1, pre-entry capture | a loader-breakpoint dump before OEP/entry |

See `RE/dump-techniques.md` for the longer catalogue and what each proves.

## Non-goals and boundaries (read this)

- **Defensive and self-applied.** `acquire` operates on a PID the user **owns and
  debugs on their own machine**. `analyze` operates on a snapshot the user
  captured. There is no capability for attacking, enumerating, or reading other
  users' processes.
- **It is not, and must never be documented as, a tool for evading
  antivirus/EDR, attacking other processes, or hiding malware.** No such feature
  exists and none may be added.
- **No protection features.** dumpscore does not pack, encrypt, obfuscate, add
  anti-debug, or otherwise modify your binary. It only scores exposure. Fixing a
  high score is your build's job (packing, encryption, IAT obfuscation,
  anti-dump, delayed decryption, secret hygiene).
- **Never executes code.** dumpscore never runs, loads, or maps captured or
  rebuilt bytes. "Rebuild" (T4) means parse-and-validate only; the rebuilt image
  is written to disk purely for inspection.
- **Fully offline.** No network, no telemetry, no auto-update, no analytics.
- **x86-64 PE only** in v1 (no ELF/Mach-O, no x86-32).
