// SPDX-License-Identifier: MIT
//
// Windows capture backend for `dumpscore acquire`.
//
// This file is compiled ONLY on Windows (CMake excludes it from the portable
// build; it is additionally wrapped in `#if defined(_WIN32)` as a belt-and-
// braces guard). The portable core and the Linux CI build never reference any
// symbol defined here.
//
// It compiles under MSVC /W4 /WX in the Windows CI job. See
// RE/acquire-windows.md for the Windows build and capture commands.
//
// Ethics: acquire operates on a PID the user owns and debugs on their own
// machine. It only reads memory and writes a snapshot; it never injects,
// patches, or executes anything in the target.
#if defined(_WIN32)

// clang-format off
#include <windows.h>
#include <tlhelp32.h>
#include <dbghelp.h>
// clang-format on

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "dumpscore/acquire.h"
#include "dumpscore/version.h"

namespace dumpscore {
namespace {

using nlohmann::json;

std::string hex(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

std::string narrow(const wchar_t* w) {
    if (!w) {
        return {};
    }
    const int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) {
        return {};
    }
    std::string s(static_cast<size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), len, nullptr, nullptr);
    return s;
}

std::string protect_string(DWORD protect) {
    const DWORD masked = protect & 0xFF;
    const bool x = (masked & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                              PAGE_EXECUTE_WRITECOPY)) != 0;
    const bool r = (masked & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                              PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
    const bool w = (masked & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE |
                              PAGE_EXECUTE_WRITECOPY)) != 0;
    std::string s;
    if (r) {
        s.push_back('r');
    }
    if (w) {
        s.push_back('w');
    }
    if (x) {
        s.push_back('x');
    }
    return s;
}

const char* region_type_string(DWORD type) {
    if (type & MEM_IMAGE) {
        return "image";
    }
    if (type & MEM_MAPPED) {
        return "mapped";
    }
    if (type & MEM_PRIVATE) {
        return "private";
    }
    return "unknown";
}

struct Module {
    std::string name;
    std::string path;
    uint64_t base = 0;
    uint64_t size = 0;
};

bool enumerate_modules(DWORD pid, std::vector<Module>& out) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        return false;
    }
    MODULEENTRY32W me;
    me.dwSize = sizeof(me);
    bool ok = Module32FirstW(snap, &me) == TRUE;
    while (ok) {
        Module m;
        m.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
        m.size = me.modBaseSize;
        m.path = narrow(me.szExePath);
        m.name = narrow(me.szModule);
        out.push_back(std::move(m));
        ok = Module32NextW(snap, &me) == TRUE;
    }
    CloseHandle(snap);
    return !out.empty();
}

// Read `len` bytes from the target at `address`; returns the bytes actually read.
std::vector<uint8_t> read_remote(HANDLE proc, uint64_t address, size_t len) {
    std::vector<uint8_t> buf(len);
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(address), buf.data(), len, &got)) {
        buf.resize(got);
    } else {
        buf.resize(got);
    }
    return buf;
}

template <typename T>
bool read_remote_pod(HANDLE proc, uint64_t address, T& out) {
    SIZE_T got = 0;
    return ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(address), &out, sizeof(T), &got) &&
           got == sizeof(T);
}

// Best-effort export enumeration by parsing the mapped PE headers in the target.
void read_exports(HANDLE proc, const Module& mod, json& exports_json) {
    uint32_t e_lfanew = 0;
    if (!read_remote_pod(proc, mod.base + 0x3C, e_lfanew)) {
        return;
    }
    const uint64_t nt = mod.base + e_lfanew;
    uint32_t sig = 0;
    if (!read_remote_pod(proc, nt, sig) || sig != 0x00004550) {
        return;
    }
    // Optional header (PE32+) begins at nt + 24; export dir is DataDirectory[0]
    // at optional-header + 112.
    const uint64_t opt = nt + 24;
    uint32_t export_rva = 0, export_size = 0;
    if (!read_remote_pod(proc, opt + 112, export_rva) ||
        !read_remote_pod(proc, opt + 116, export_size) || export_rva == 0) {
        return;
    }
    const uint64_t ed = mod.base + export_rva;
    uint32_t number_of_names = 0, names_rva = 0, ordinals_rva = 0, functions_rva = 0;
    read_remote_pod(proc, ed + 0x18, number_of_names);
    read_remote_pod(proc, ed + 0x1C, functions_rva);
    read_remote_pod(proc, ed + 0x20, names_rva);
    read_remote_pod(proc, ed + 0x24, ordinals_rva);

    const uint32_t cap = number_of_names > 65536 ? 65536 : number_of_names;
    for (uint32_t i = 0; i < cap; ++i) {
        uint32_t name_rva = 0;
        uint16_t ordinal = 0;
        if (!read_remote_pod(proc, mod.base + names_rva + i * 4, name_rva) ||
            !read_remote_pod(proc, mod.base + ordinals_rva + i * 2, ordinal)) {
            break;
        }
        uint32_t func_rva = 0;
        if (!read_remote_pod(proc, mod.base + functions_rva + ordinal * 4, func_rva)) {
            break;
        }
        // Read the export name (bounded).
        std::string name;
        for (uint32_t k = 0; k < 512; ++k) {
            char c = 0;
            if (!read_remote_pod(proc, mod.base + name_rva + k, c) || c == '\0') {
                break;
            }
            name.push_back(c);
        }
        if (!name.empty()) {
            json e;
            e["name"] = name;
            e["rva"] = hex(func_rva);
            exports_json.push_back(std::move(e));
        }
    }
}

void suspend_all_threads(DWORD pid, std::vector<DWORD>& suspended) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return;
    }
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != pid) {
            continue;
        }
        HANDLE th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
        if (th) {
            if (SuspendThread(th) != static_cast<DWORD>(-1)) {
                suspended.push_back(te.th32ThreadID);
            }
            CloseHandle(th);
        }
    }
    CloseHandle(snap);
}

void resume_threads(const std::vector<DWORD>& threads) {
    for (DWORD tid : threads) {
        HANDLE th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);
        if (th) {
            ResumeThread(th);
            CloseHandle(th);
        }
    }
}

bool write_minidump(HANDLE proc, DWORD pid, const std::filesystem::path& path, std::string& err) {
    HANDLE file = CreateFileW(path.wstring().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        err = "cannot create minidump file";
        return false;
    }
    const MINIDUMP_TYPE type = static_cast<MINIDUMP_TYPE>(
        MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo | MiniDumpWithHandleData);
    const BOOL ok = MiniDumpWriteDump(proc, pid, file, type, nullptr, nullptr, nullptr);
    CloseHandle(file);
    if (!ok) {
        err = "MiniDumpWriteDump failed";
        return false;
    }
    return true;
}

} // namespace

Status acquire_windows(const AcquireOptions& opts, std::string& error_out) {
    namespace fs = std::filesystem;

    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, opts.pid);
    if (!proc) {
        error_out = "OpenProcess failed (need matching privileges / a process you own)";
        return Status::IoError;
    }

    std::vector<Module> modules;
    if (!enumerate_modules(opts.pid, modules)) {
        CloseHandle(proc);
        error_out = "could not enumerate modules for the target process";
        return Status::IoError;
    }

    // Pick the target module.
    const Module* target = nullptr;
    if (opts.module == "auto") {
        target = &modules.front(); // main module is first from Toolhelp
    } else {
        for (const Module& m : modules) {
            if (_stricmp(m.name.c_str(), opts.module.c_str()) == 0) {
                target = &m;
                break;
            }
        }
    }
    if (!target) {
        CloseHandle(proc);
        error_out = "module '" + opts.module + "' not found in the target process";
        return Status::InvalidArgument;
    }

    std::vector<DWORD> suspended;
    if (opts.suspend) {
        suspend_all_threads(opts.pid, suspended);
    }

    std::error_code ec;
    fs::create_directories(opts.out, ec);
    fs::create_directories(opts.out / "regions", ec);

    json manifest;
    manifest["format_version"] = "1.0";
    manifest["acquirer"] = std::string(kProjectName) + "/" + std::string(kVersion);
    {
        // created_utc (informational; not part of any scored field).
        char ts[32] = {0};
        SYSTEMTIME st;
        GetSystemTime(&st);
        std::snprintf(ts, sizeof(ts), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                      static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wMonth),
                      static_cast<unsigned>(st.wDay), static_cast<unsigned>(st.wHour),
                      static_cast<unsigned>(st.wMinute), static_cast<unsigned>(st.wSecond));
        manifest["created_utc"] = ts;
    }

    json jtarget;
    jtarget["module_name"] = target->name;
    jtarget["module_path"] = target->path;
    jtarget["image_base"] = hex(target->base);
    jtarget["image_size"] = target->size;
    jtarget["suspended"] = opts.suspend;
    jtarget["captured_before_entry"] = false; // on-load trigger is a roadmap item
    manifest["target"] = jtarget;

    json jmods = json::array();
    for (const Module& m : modules) {
        json jm;
        jm["name"] = m.name;
        jm["path"] = m.path;
        jm["base"] = hex(m.base);
        jm["size"] = m.size;
        json exports = json::array();
        read_exports(proc, m, exports);
        jm["exports"] = std::move(exports);
        jmods.push_back(std::move(jm));
    }
    manifest["modules"] = std::move(jmods);

    // Walk the target module's address range and capture committed regions.
    json jregions = json::array();
    uint64_t addr = target->base;
    const uint64_t end = target->base + target->size;
    while (addr < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) {
            break;
        }
        const uint64_t region_base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        const uint64_t region_size = mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_GUARD) == 0 &&
            (mbi.Protect & PAGE_NOACCESS) == 0) {
            const size_t to_read = static_cast<size_t>(
                (region_base + region_size > end) ? (end - region_base) : region_size);
            std::vector<uint8_t> bytes = read_remote(proc, region_base, to_read);
            if (!bytes.empty()) {
                const std::string fname = "regions/" + hex(region_base).substr(2) + ".bin";
                std::ofstream rf(opts.out / fname, std::ios::binary);
                rf.write(reinterpret_cast<const char*>(bytes.data()),
                         static_cast<std::streamsize>(bytes.size()));
                json jr;
                jr["base"] = hex(region_base);
                jr["size"] = region_size;
                jr["protect"] = protect_string(mbi.Protect);
                jr["state"] = "commit";
                jr["type"] = region_type_string(mbi.Type);
                jr["file"] = fname;
                jregions.push_back(std::move(jr));
            }
        }
        if (region_size == 0) {
            break;
        }
        addr = region_base + region_size;
    }
    manifest["regions"] = std::move(jregions);

    bool minidump_ok = true;
    std::string minidump_err;
    if (opts.minidump) {
        minidump_ok = write_minidump(proc, opts.pid, opts.out / "minidump.dmp", minidump_err);
    }

    if (opts.suspend) {
        resume_threads(suspended);
    }
    CloseHandle(proc);

    std::ofstream mf(opts.out / "manifest.json", std::ios::binary);
    if (!mf) {
        error_out = "cannot write manifest.json";
        return Status::IoError;
    }
    const std::string text = manifest.dump(2);
    mf.write(text.data(), static_cast<std::streamsize>(text.size()));

    if (!minidump_ok) {
        error_out = "snapshot written, but " + minidump_err;
        return Status::IoError;
    }
    return Status::Ok;
}

} // namespace dumpscore

#endif // defined(_WIN32)
