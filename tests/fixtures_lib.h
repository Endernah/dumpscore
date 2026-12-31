// SPDX-License-Identifier: MIT
//
// Test-support: synthesize PE images, snapshot directories, and minidumps from
// hand-built byte buffers. No Windows, no real processes -- the whole analyze
// pipeline is exercised against bytes we construct here.
#ifndef DUMPSCORE_TESTS_FIXTURES_LIB_H
#define DUMPSCORE_TESTS_FIXTURES_LIB_H

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace ds_fixtures {

// Fake dependency module that the "leaky" import table resolves against.
constexpr uint64_t kFakeLibBase = 0x7ff000000000ull;
constexpr uint64_t kFakeLibSize = 0x100000ull;

// Target module ("app.exe") layout.
constexpr uint64_t kAppBase = 0x140000000ull;
constexpr uint32_t kAppImageSize = 0x4000u;

// The canary string planted in the leaky fixture's data section.
extern const char* const kLeakyCanary;

// A deterministic, valid x86-64 instruction stream with moderate entropy
// (plausible plaintext code). `size` bytes.
std::vector<uint8_t> make_code_bytes(size_t size);

// Deterministic high-entropy (pseudo-random) bytes -- models encrypted/packed.
std::vector<uint8_t> make_high_entropy_bytes(size_t size, uint64_t seed);

struct RegionSlice {
    uint64_t base = 0;
    uint64_t size = 0;
    std::string protect;
    std::string type;
    size_t image_offset = 0;
    size_t image_length = 0;
};

struct BuiltModule {
    std::vector<uint8_t> image;
    uint64_t image_base = 0;
    uint32_t size_of_image = 0;
    std::vector<RegionSlice> regions;
};

// Build an in-memory PE32+ image (RVA-laid-out). code_bytes fills .text; when
// with_imports, an IAT of iat_values + an import descriptor + dll name are
// placed in .data and wired into the data directories. A non-empty canary is
// planted in .data. If wipe_headers, the header page is zeroed afterwards
// (models a dumper-hostile, header-stripped image).
BuiltModule build_intact_pe(uint64_t image_base, bool with_imports,
                            const std::vector<uint64_t>& iat_values, const std::string& canary,
                            const std::vector<uint8_t>& code_bytes, bool wipe_headers);

// Write the three canonical snapshot directories.
void write_leaky(const std::filesystem::path& dir);
void write_sealed(const std::filesystem::path& dir);
void write_partial(const std::filesystem::path& dir);

// Build a minimal synthetic minidump (header + module list + memory list +
// memory info list) exercising the portable minidump reader.
std::vector<uint8_t> build_synthetic_minidump();

} // namespace ds_fixtures

#endif // DUMPSCORE_TESTS_FIXTURES_LIB_H
