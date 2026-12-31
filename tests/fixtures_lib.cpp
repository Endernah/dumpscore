// SPDX-License-Identifier: MIT
#include "fixtures_lib.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

#include <nlohmann/json.hpp>

namespace ds_fixtures {
namespace fs = std::filesystem;
using nlohmann::json;

const char* const kLeakyCanary = "SUPER_SECRET_LICENSE_KEY_ABCDEF";

namespace {

struct Export {
    const char* name;
    uint64_t rva;
};
constexpr Export kFakeExports[] = {
    {"ExitProcess", 0x1000},
    {"GetProcAddress", 0x2000},
    {"LoadLibraryA", 0x3000},
    {"VirtualAlloc", 0x4000},
};

void put16(std::vector<uint8_t>& b, size_t o, uint16_t v) {
    if (o + 2 <= b.size()) {
        std::memcpy(b.data() + o, &v, 2);
    }
}
void put32(std::vector<uint8_t>& b, size_t o, uint32_t v) {
    if (o + 4 <= b.size()) {
        std::memcpy(b.data() + o, &v, 4);
    }
}
void put64(std::vector<uint8_t>& b, size_t o, uint64_t v) {
    if (o + 8 <= b.size()) {
        std::memcpy(b.data() + o, &v, 8);
    }
}
void putbytes(std::vector<uint8_t>& b, size_t o, const void* p, size_t n) {
    if (o + n <= b.size()) {
        std::memcpy(b.data() + o, p, n);
    }
}

std::string hex(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

std::string region_filename(uint64_t base) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "regions/%llx.bin", static_cast<unsigned long long>(base));
    return buf;
}

// Deterministic 64-bit mixer (splitmix64).
uint64_t splitmix64(uint64_t& state) {
    uint64_t z = (state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

void write_manifest_and_regions(const fs::path& dir, const BuiltModule& built, json& manifest) {
    std::error_code ec;
    fs::create_directories(dir / "regions", ec);

    json jregions = json::array();
    for (const RegionSlice& s : built.regions) {
        const std::string fname = region_filename(s.base);
        std::ofstream rf(dir / fname, std::ios::binary);
        rf.write(reinterpret_cast<const char*>(built.image.data() + s.image_offset),
                 static_cast<std::streamsize>(s.image_length));
        json jr;
        jr["base"] = hex(s.base);
        jr["size"] = s.size;
        jr["protect"] = s.protect;
        jr["state"] = "commit";
        jr["type"] = s.type;
        jr["file"] = fname;
        jregions.push_back(std::move(jr));
    }
    manifest["regions"] = std::move(jregions);

    std::ofstream mf(dir / "manifest.json", std::ios::binary);
    const std::string text = manifest.dump(2);
    mf.write(text.data(), static_cast<std::streamsize>(text.size()));
}

json fakelib_module_json(bool with_exports) {
    json m;
    m["name"] = "fakelib.dll";
    m["path"] = "C:\\Windows\\System32\\fakelib.dll";
    m["base"] = hex(kFakeLibBase);
    m["size"] = kFakeLibSize;
    json exports = json::array();
    if (with_exports) {
        for (const Export& e : kFakeExports) {
            json je;
            je["name"] = e.name;
            je["rva"] = hex(e.rva);
            exports.push_back(std::move(je));
        }
    }
    m["exports"] = std::move(exports);
    return m;
}

json app_module_json() {
    json m;
    m["name"] = "app.exe";
    m["path"] = "C:\\app\\app.exe";
    m["base"] = hex(kAppBase);
    m["size"] = kAppImageSize;
    m["exports"] = json::array();
    return m;
}

json base_manifest(bool suspended) {
    json manifest;
    manifest["format_version"] = "1.0";
    manifest["created_utc"] = "1970-01-01T00:00:00Z";
    manifest["acquirer"] = "synthetic";
    json target;
    target["module_name"] = "app.exe";
    target["module_path"] = "C:\\app\\app.exe";
    target["image_base"] = hex(kAppBase);
    target["image_size"] = kAppImageSize;
    target["suspended"] = suspended;
    target["captured_before_entry"] = false;
    manifest["target"] = std::move(target);
    return manifest;
}

} // namespace

std::vector<uint8_t> make_code_bytes(size_t size) {
    std::vector<uint8_t> out;
    out.reserve(size + 16);
    auto b = [&](uint8_t x) { out.push_back(x); };
    uint32_t c = 0;
    auto b32 = [&](uint32_t v) {
        b(static_cast<uint8_t>(v));
        b(static_cast<uint8_t>(v >> 8));
        b(static_cast<uint8_t>(v >> 16));
        b(static_cast<uint8_t>(v >> 24));
    };
    while (out.size() < size) {
        const uint32_t imm = c * 2654435761u + 0x12345678u;
        switch (c % 12) {
        case 0:
            b(0x55); // push rbp
            break;
        case 1:
            b(0x48), b(0x89), b(0xe5); // mov rbp, rsp
            break;
        case 2:
            b(0x48), b(0x83), b(0xec), b(static_cast<uint8_t>(0x10 + (c & 0x3f))); // sub rsp, imm8
            break;
        case 3:
            b(0xb8), b32(imm); // mov eax, imm32
            break;
        case 4:
            b(0x48), b(0x8d), b(0x05), b32(imm ^ 0xdeadbeefu); // lea rax, [rip+imm32]
            break;
        case 5:
            b(0x48), b(0x8b), b(0x45),
                b(static_cast<uint8_t>(0x80 + (c & 0x7f))); // mov rax,[rbp+d8]
            break;
        case 6:
            b(0x48), b(0x31), b(0xc0); // xor rax, rax
            break;
        case 7:
            b(0x48), b(0x01), b(0xd8); // add rax, rbx
            break;
        case 8:
            b(0xe8), b32(imm + 0x1000u); // call rel32
            break;
        case 9:
            b(0x0f), b(0x1f), b(0x40), b(0x00); // nop dword [rax]
            break;
        case 10:
            b(0x50), b(0x51), b(0x52), b(0x53), b(0x58), b(0x59), b(0x5a), b(0x5b); // push/pop
            break;
        case 11:
            b(0xc3); // ret
            break;
        default:
            b(0x90);
            break;
        }
        ++c;
    }
    out.resize(size);
    return out;
}

std::vector<uint8_t> make_high_entropy_bytes(size_t size, uint64_t seed) {
    std::vector<uint8_t> out(size);
    uint64_t state = seed ? seed : 0xD1CE;
    size_t i = 0;
    while (i < size) {
        const uint64_t r = splitmix64(state);
        for (int k = 0; k < 8 && i < size; ++k, ++i) {
            out[i] = static_cast<uint8_t>(r >> (k * 8));
        }
    }
    return out;
}

BuiltModule build_intact_pe(uint64_t image_base, bool with_imports,
                            const std::vector<uint64_t>& iat_values, const std::string& canary,
                            const std::vector<uint8_t>& code_bytes, bool wipe_headers) {
    const uint32_t code_rva = 0x1000;
    const uint32_t code_size = 0x2000;
    const uint32_t data_rva = 0x3000;
    const uint32_t data_size = 0x1000;
    const uint32_t size_of_image = 0x4000;
    const uint32_t size_of_headers = 0x400;

    std::vector<uint8_t> img(size_of_image, 0);

    const uint32_t e_lfanew = 0x80;
    img[0] = 'M';
    img[1] = 'Z';
    put32(img, 0x3C, e_lfanew);
    put32(img, e_lfanew, 0x00004550u); // 'PE\0\0'

    const size_t fh = e_lfanew + 4;
    put16(img, fh + 0, 0x8664);  // Machine = AMD64
    put16(img, fh + 2, 2);       // NumberOfSections
    put16(img, fh + 16, 0x00F0); // SizeOfOptionalHeader
    put16(img, fh + 18, 0x0022); // Characteristics

    const size_t oh = fh + 20;
    put16(img, oh + 0, 0x020B);           // PE32+ magic
    put32(img, oh + 16, code_rva);        // AddressOfEntryPoint
    put64(img, oh + 24, image_base);      // ImageBase
    put32(img, oh + 32, 0x1000);          // SectionAlignment
    put32(img, oh + 36, 0x200);           // FileAlignment
    put32(img, oh + 56, size_of_image);   // SizeOfImage
    put32(img, oh + 60, size_of_headers); // SizeOfHeaders
    put32(img, oh + 108, 16);             // NumberOfRvaAndSizes

    const size_t dd = oh + 112;
    if (with_imports) {
        put32(img, dd + 1 * 8 + 0, data_rva + 0x100); // import table rva
        put32(img, dd + 1 * 8 + 4, 40);
        put32(img, dd + 12 * 8 + 0, data_rva + 0x000); // IAT rva
        put32(img, dd + 12 * 8 + 4, static_cast<uint32_t>(iat_values.size() * 8));
    }

    const size_t sect = oh + 0x00F0;
    const char text_name[8] = {'.', 't', 'e', 'x', 't', 0, 0, 0};
    putbytes(img, sect + 0, text_name, 8);
    put32(img, sect + 8, code_size);   // VirtualSize
    put32(img, sect + 12, code_rva);   // VirtualAddress
    put32(img, sect + 16, code_size);  // SizeOfRawData
    put32(img, sect + 20, code_rva);   // PointerToRawData (raw == virtual)
    put32(img, sect + 36, 0x60000020); // CODE | EXECUTE | READ

    const char data_name[8] = {'.', 'd', 'a', 't', 'a', 0, 0, 0};
    putbytes(img, sect + 40 + 0, data_name, 8);
    put32(img, sect + 40 + 8, data_size);
    put32(img, sect + 40 + 12, data_rva);
    put32(img, sect + 40 + 16, data_size);
    put32(img, sect + 40 + 20, data_rva);
    put32(img, sect + 40 + 36, 0xC0000040); // INITIALIZED_DATA | READ | WRITE

    // .text contents.
    putbytes(img, code_rva, code_bytes.data(), std::min<size_t>(code_bytes.size(), code_size));

    // .data contents: IAT + import descriptor + dll name + canary.
    if (with_imports) {
        for (size_t i = 0; i < iat_values.size(); ++i) {
            put64(img, data_rva + i * 8, iat_values[i]);
        }
        put64(img, data_rva + iat_values.size() * 8, 0); // terminator
        const size_t desc = data_rva + 0x100;
        put32(img, desc + 0, 0);                 // OriginalFirstThunk
        put32(img, desc + 12, data_rva + 0x200); // Name rva
        put32(img, desc + 16, data_rva + 0x000); // FirstThunk rva (IAT)
        const char* dll = "fakelib.dll";
        putbytes(img, data_rva + 0x200, dll, std::strlen(dll) + 1);
    }
    if (!canary.empty()) {
        putbytes(img, data_rva + 0x300, canary.data(), canary.size());
    }

    if (wipe_headers) {
        std::fill(img.begin(), img.begin() + size_of_headers, uint8_t{0});
    }

    BuiltModule out;
    out.image = std::move(img);
    out.image_base = image_base;
    out.size_of_image = size_of_image;
    out.regions.push_back({image_base + 0, 0x1000, "r", "image", 0, 0x1000});
    out.regions.push_back({image_base + code_rva, code_size, "rx", "image", code_rva, code_size});
    out.regions.push_back({image_base + data_rva, data_size, "rw", "image", data_rva, data_size});
    return out;
}

void write_leaky(const fs::path& dir) {
    const std::vector<uint8_t> code = make_code_bytes(0x2000);
    std::vector<uint64_t> iat;
    for (const Export& e : kFakeExports) {
        iat.push_back(kFakeLibBase + e.rva);
    }
    const BuiltModule built =
        build_intact_pe(kAppBase, /*with_imports=*/true, iat, kLeakyCanary, code, false);

    json manifest = base_manifest(/*suspended=*/true);
    manifest["modules"] = json::array({app_module_json(), fakelib_module_json(true)});
    write_manifest_and_regions(dir, built, manifest);
}

void write_partial(const fs::path& dir) {
    const std::vector<uint8_t> code = make_high_entropy_bytes(0x2000, 0xABCDEF);
    const BuiltModule built =
        build_intact_pe(kAppBase, /*with_imports=*/false, {}, "", code, false);

    json manifest = base_manifest(/*suspended=*/false);
    manifest["modules"] = json::array({app_module_json(), fakelib_module_json(true)});
    write_manifest_and_regions(dir, built, manifest);
}

void write_sealed(const fs::path& dir) {
    const std::vector<uint8_t> code = make_high_entropy_bytes(0x2000, 0x135791);
    const BuiltModule built =
        build_intact_pe(kAppBase, /*with_imports=*/false, {}, "", code, /*wipe_headers=*/true);

    json manifest = base_manifest(/*suspended=*/false);
    manifest["modules"] = json::array({app_module_json(), fakelib_module_json(false)});
    write_manifest_and_regions(dir, built, manifest);
}

std::vector<uint8_t> build_synthetic_minidump() {
    // Layout: header | stream directory | module list | memory list |
    // memory info list | module-name string | memory bytes.
    std::vector<uint8_t> b;
    auto reserve_at = [&](size_t end) {
        if (b.size() < end) {
            b.resize(end, 0);
        }
    };

    const uint32_t header_size = 32;
    const uint32_t num_streams = 3;
    const uint32_t dir_rva = header_size;
    const uint32_t dir_size = num_streams * 12;

    const uint32_t module_rva = dir_rva + dir_size;
    const uint32_t module_list_size = 4 + 108; // count + one module
    const uint32_t memory_rva = module_rva + module_list_size;
    const uint32_t memory_list_size = 4 + 16; // count + one descriptor
    const uint32_t meminfo_rva = memory_rva + memory_list_size;
    const uint32_t meminfo_size = 16 + 48; // header + one entry
    const uint32_t name_rva = meminfo_rva + meminfo_size;
    const std::u16string name = u"test.dll";
    const uint32_t name_size = 4 + static_cast<uint32_t>(name.size() * 2);
    const uint32_t mem_bytes_rva = name_rva + name_size;

    const uint64_t mod_base = 0x400000;
    const uint64_t mod_size = 0x1000;
    const std::vector<uint8_t> mem_bytes = {'M', 'Z', 0x90, 0x00, 1, 2,  3,  4,
                                            5,   6,   7,    8,    9, 10, 11, 12};

    reserve_at(mem_bytes_rva + mem_bytes.size());

    // Header.
    put32(b, 0, 0x504D444Du); // 'MDMP'
    put32(b, 4, 0xA793);      // version
    put32(b, 8, num_streams);
    put32(b, 12, dir_rva);

    // Stream directory.
    put32(b, dir_rva + 0 * 12 + 0, 4); // ModuleListStream
    put32(b, dir_rva + 0 * 12 + 4, module_list_size);
    put32(b, dir_rva + 0 * 12 + 8, module_rva);
    put32(b, dir_rva + 1 * 12 + 0, 5); // MemoryListStream
    put32(b, dir_rva + 1 * 12 + 4, memory_list_size);
    put32(b, dir_rva + 1 * 12 + 8, memory_rva);
    put32(b, dir_rva + 2 * 12 + 0, 16); // MemoryInfoListStream
    put32(b, dir_rva + 2 * 12 + 4, meminfo_size);
    put32(b, dir_rva + 2 * 12 + 8, meminfo_rva);

    // Module list.
    put32(b, module_rva, 1);
    const size_t m = module_rva + 4;
    put64(b, m + 0, mod_base);
    put32(b, m + 8, static_cast<uint32_t>(mod_size));
    put32(b, m + 20, name_rva); // ModuleNameRva

    // Memory list.
    put32(b, memory_rva, 1);
    const size_t md = memory_rva + 4;
    put64(b, md + 0, mod_base);                                // StartOfMemoryRange
    put32(b, md + 8, static_cast<uint32_t>(mem_bytes.size())); // DataSize
    put32(b, md + 12, mem_bytes_rva);                          // Rva

    // Memory info list.
    put32(b, meminfo_rva + 0, 16); // SizeOfHeader
    put32(b, meminfo_rva + 4, 48); // SizeOfEntry
    put64(b, meminfo_rva + 8, 1);  // NumberOfEntries
    const size_t mi = meminfo_rva + 16;
    put64(b, mi + 0, mod_base);   // BaseAddress
    put64(b, mi + 24, mod_size);  // RegionSize
    put32(b, mi + 32, 0x1000);    // State = MEM_COMMIT
    put32(b, mi + 36, 0x20);      // Protect = PAGE_EXECUTE_READ
    put32(b, mi + 40, 0x1000000); // Type = MEM_IMAGE

    // Module-name MINIDUMP_STRING.
    put32(b, name_rva, static_cast<uint32_t>(name.size() * 2));
    for (size_t i = 0; i < name.size(); ++i) {
        put16(b, name_rva + 4 + i * 2, static_cast<uint16_t>(name[i]));
    }

    // Memory bytes.
    putbytes(b, mem_bytes_rva, mem_bytes.data(), mem_bytes.size());
    return b;
}

} // namespace ds_fixtures
