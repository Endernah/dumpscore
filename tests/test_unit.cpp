// SPDX-License-Identifier: MIT
//
// Unit tests: PE parser (valid/malformed/truncated), entropy, Zydis page
// classification, IAT resolver, minidump reader, rebuild round-trip, the
// overall-score formula, and a parser fuzz loop over hostile bytes.
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "dumpscore/disasm.h"
#include "dumpscore/entropy.h"
#include "dumpscore/minidump.h"
#include "dumpscore/pe.h"
#include "dumpscore/registry.h"
#include "dumpscore/snapshot.h"
#include "dumpscore/technique.h"

#include "fixtures_lib.h"
#include "test_util.h"

using namespace dumpscore;
using nlohmann::json;

namespace {

// Build an in-memory snapshot from a BuiltModule plus the fake module map.
Snapshot make_snapshot(const ds_fixtures::BuiltModule& built, bool fakelib_exports) {
    Snapshot s;
    s.format_version = "1.0";
    s.target.module_name = "app.exe";
    s.target.image_base = built.image_base;
    s.target.image_size = built.size_of_image;

    ModuleInfo app;
    app.name = "app.exe";
    app.base = built.image_base;
    app.size = built.size_of_image;
    s.modules.push_back(app);

    ModuleInfo fl;
    fl.name = "fakelib.dll";
    fl.base = ds_fixtures::kFakeLibBase;
    fl.size = ds_fixtures::kFakeLibSize;
    if (fakelib_exports) {
        fl.exports = {{"ExitProcess", 0x1000},
                      {"GetProcAddress", 0x2000},
                      {"LoadLibraryA", 0x3000},
                      {"VirtualAlloc", 0x4000}};
    }
    s.modules.push_back(fl);

    for (const ds_fixtures::RegionSlice& sl : built.regions) {
        Region r;
        r.base = sl.base;
        r.size = sl.size;
        r.protect = parse_protect(sl.protect);
        r.type = parse_region_type(sl.type);
        r.state = "commit";
        r.data.assign(built.image.begin() + sl.image_offset,
                      built.image.begin() + sl.image_offset + sl.image_length);
        s.regions.push_back(std::move(r));
    }
    return s;
}

std::vector<uint64_t> fakelib_iat() {
    return {ds_fixtures::kFakeLibBase + 0x1000, ds_fixtures::kFakeLibBase + 0x2000,
            ds_fixtures::kFakeLibBase + 0x3000, ds_fixtures::kFakeLibBase + 0x4000};
}

TechniqueResult run_one(const std::unique_ptr<Technique>& t, const Snapshot& s) {
    AnalyzeOptions opts;
    opts.write_rebuilt = false; // keep unit tests off disk
    return t->run(s, opts);
}

void test_entropy() {
    std::vector<uint8_t> zeros(1024, 0);
    DS_CHECK(shannon_entropy(ByteView(zeros)) == 0.0);

    std::vector<uint8_t> two(1024);
    for (size_t i = 0; i < two.size(); ++i) {
        two[i] = (i & 1) ? 0xFF : 0x00;
    }
    DS_CHECK(std::fabs(shannon_entropy(ByteView(two)) - 1.0) < 1e-9);

    std::vector<uint8_t> uniform(1024);
    for (size_t i = 0; i < uniform.size(); ++i) {
        uniform[i] = static_cast<uint8_t>(i & 0xFF);
    }
    DS_CHECK(std::fabs(shannon_entropy(ByteView(uniform)) - 8.0) < 1e-9);

    DS_CHECK(shannon_entropy(ByteView()) == 0.0);
}

void test_classify() {
    const std::vector<uint8_t> code = ds_fixtures::make_code_bytes(4096);
    const double code_e = shannon_entropy(ByteView(code));
    const DisasmStats code_s = linear_decode_x64(ByteView(code));
    std::fprintf(stderr, "  code: entropy=%.3f code_fraction=%.3f valid=%zu avglen=%.2f\n", code_e,
                 code_s.code_fraction(), code_s.valid_instructions, code_s.avg_instruction_length);
    DS_CHECK(classify_page(code_e, code_s) == PageClass::PlaintextCode);

    const std::vector<uint8_t> rnd = ds_fixtures::make_high_entropy_bytes(4096, 7);
    const double rnd_e = shannon_entropy(ByteView(rnd));
    DS_CHECK(rnd_e >= 7.2);
    DS_CHECK(classify_page(rnd_e, linear_decode_x64(ByteView(rnd))) ==
             PageClass::EncryptedOrPacked);

    std::vector<uint8_t> zeros(4096, 0);
    DS_CHECK(classify_page(shannon_entropy(ByteView(zeros)), linear_decode_x64(ByteView(zeros))) ==
             PageClass::Data);

    std::vector<uint8_t> int3(4096, 0xCC);
    DS_CHECK(classify_page(shannon_entropy(ByteView(int3)), linear_decode_x64(ByteView(int3))) ==
             PageClass::Data);
}

void test_pe_parse_valid() {
    const ds_fixtures::BuiltModule built = ds_fixtures::build_intact_pe(
        ds_fixtures::kAppBase, true, fakelib_iat(), ds_fixtures::kLeakyCanary,
        ds_fixtures::make_code_bytes(0x2000), false);
    const auto parsed = parse_in_memory_pe(ByteView(built.image));
    DS_CHECK(static_cast<bool>(parsed));
    if (parsed) {
        const PeImage& pe = parsed.value();
        DS_CHECK(pe.has_dos_magic);
        DS_CHECK(pe.has_pe_signature);
        DS_CHECK(pe.is_pe32_plus);
        DS_CHECK(pe.section_table_complete);
        DS_CHECK(pe.number_of_sections == 2);
        DS_CHECK(pe.entry_point_in_section());
        const auto imp = pe.directory(PeImage::kDirImport);
        DS_CHECK(imp.has_value() && imp->rva != 0);
    }
}

void test_pe_parse_malformed() {
    // Empty / too small.
    DS_CHECK(!parse_in_memory_pe(ByteView()));
    std::vector<uint8_t> one(1, 'M');
    DS_CHECK(!parse_in_memory_pe(ByteView(one)));

    // All zero: parses but nothing PE-like.
    std::vector<uint8_t> zeros(0x400, 0);
    const auto z = parse_in_memory_pe(ByteView(zeros));
    DS_CHECK(static_cast<bool>(z));
    if (z) {
        DS_CHECK(!z.value().has_dos_magic);
        DS_CHECK(!z.value().has_pe_signature);
    }

    // Valid MZ but e_lfanew points way out of bounds -> no crash, no PE sig.
    std::vector<uint8_t> buf(0x100, 0);
    buf[0] = 'M';
    buf[1] = 'Z';
    uint32_t huge = 0x7fffffff;
    std::memcpy(buf.data() + 0x3C, &huge, 4);
    const auto m = parse_in_memory_pe(ByteView(buf));
    DS_CHECK(static_cast<bool>(m));
    if (m) {
        DS_CHECK(m.value().has_dos_magic);
        DS_CHECK(!m.value().has_pe_signature);
    }

    // Truncated after the DOS magic.
    std::vector<uint8_t> trunc = {'M', 'Z', 0x90};
    const auto t = parse_in_memory_pe(ByteView(trunc));
    DS_CHECK(static_cast<bool>(t));
    if (t) {
        DS_CHECK(!t.value().has_pe_signature);
    }
}

void test_iat_resolver() {
    const ds_fixtures::BuiltModule leaky =
        ds_fixtures::build_intact_pe(ds_fixtures::kAppBase, true, fakelib_iat(), "",
                                     ds_fixtures::make_code_bytes(0x2000), false);
    const Snapshot s = make_snapshot(leaky, true);
    const auto t = make_iat_reconstructability();
    const TechniqueResult r = run_one(t, s);
    std::fprintf(stderr, "  T3: exposure=%.2f method=%s discovered=%s\n", r.exposure,
                 r.details.value("method", std::string("?")).c_str(),
                 r.details.value("thunks_discovered", json(0)).dump().c_str());
    DS_CHECK(!r.skipped);
    DS_CHECK(r.exposure >= 99.0);
    DS_CHECK(r.details.value("method", std::string()) == std::string("header"));

    // No imports, no resolvable pointers -> 0.
    const ds_fixtures::BuiltModule noimp =
        ds_fixtures::build_intact_pe(ds_fixtures::kAppBase, false, {}, "",
                                     ds_fixtures::make_high_entropy_bytes(0x2000, 3), false);
    const Snapshot s2 = make_snapshot(noimp, true);
    const TechniqueResult r2 = run_one(t, s2);
    DS_CHECK(r2.exposure < 1.0);
}

void test_rebuild_roundtrip() {
    const ds_fixtures::BuiltModule leaky =
        ds_fixtures::build_intact_pe(ds_fixtures::kAppBase, true, fakelib_iat(), "",
                                     ds_fixtures::make_code_bytes(0x2000), false);
    const Snapshot s = make_snapshot(leaky, true);
    const auto t = make_rebuild_feasibility();
    const TechniqueResult r = run_one(t, s);
    std::fprintf(stderr, "  T4: exposure=%.2f\n", r.exposure);
    DS_CHECK(!r.skipped);
    DS_CHECK(r.exposure >= 90.0);
    DS_CHECK(r.details.value("reparse_ok", false));
}

void test_minidump() {
    const std::vector<uint8_t> dmp = ds_fixtures::build_synthetic_minidump();
    const auto parsed = parse_minidump(ByteView(dmp));
    DS_CHECK(static_cast<bool>(parsed));
    if (parsed) {
        const Snapshot& s = parsed.value();
        DS_CHECK(s.modules.size() == 1);
        if (!s.modules.empty()) {
            DS_CHECK(s.modules.front().name == std::string("test.dll"));
        }
        DS_CHECK(s.regions.size() == 1);
        if (!s.regions.empty()) {
            DS_CHECK(s.regions.front().executable());
            DS_CHECK(s.regions.front().type == RegionType::Image);
        }
        DS_CHECK(s.target.image_base == 0x400000);
    }

    // Truncated and garbage inputs fail gracefully.
    std::vector<uint8_t> trunc(dmp.begin(), dmp.begin() + 8);
    DS_CHECK(!parse_minidump(ByteView(trunc)));
    std::vector<uint8_t> garbage = ds_fixtures::make_high_entropy_bytes(256, 99);
    (void) parse_minidump(ByteView(garbage)); // must not crash
    DS_CHECK(true);
}

void test_overall_formula() {
    // Skipped techniques excluded; canary forces 100.
    std::vector<TechniqueResult> rs;
    TechniqueResult t1;
    t1.id = "T1";
    t1.exposure = 80.0;
    t1.weight = 1.0;
    rs.push_back(t1);
    TechniqueResult t6;
    t6.id = "T6";
    t6.skipped = true;
    t6.exposure = 0.0;
    t6.weight = 0.25;
    rs.push_back(t6);
    DS_CHECK(std::fabs(compute_overall(rs) - 80.0) < 1e-9);

    TechniqueResult t5;
    t5.id = "T5";
    t5.exposure = 100.0;
    t5.weight = 0.25;
    t5.details["canary_hit"] = true;
    rs.push_back(t5);
    DS_CHECK(std::fabs(compute_overall(rs) - 100.0) < 1e-9);
}

void test_parser_fuzz() {
    // Feed hostile bytes to both parsers; the harness crashes (and the test
    // fails) on any OOB read. We only assert the calls return.
    for (uint64_t seed = 1; seed <= 64; ++seed) {
        for (size_t len :
             {size_t{0}, size_t{1}, size_t{7}, size_t{64}, size_t{333}, size_t{4096}}) {
            const std::vector<uint8_t> buf = ds_fixtures::make_high_entropy_bytes(len, seed);
            (void) parse_in_memory_pe(ByteView(buf));
            (void) parse_minidump(ByteView(buf));
        }
    }

    // Truncations of a real valid image at every 1-byte boundary up to 0x200.
    const ds_fixtures::BuiltModule built =
        ds_fixtures::build_intact_pe(ds_fixtures::kAppBase, true, fakelib_iat(), "",
                                     ds_fixtures::make_code_bytes(0x2000), false);
    for (size_t n = 0; n <= 0x200 && n <= built.image.size(); ++n) {
        const std::vector<uint8_t> prefix(built.image.begin(), built.image.begin() + n);
        (void) parse_in_memory_pe(ByteView(prefix));
    }
    DS_CHECK(true);
}

} // namespace

int main() {
    DS_RUN(test_entropy);
    DS_RUN(test_classify);
    DS_RUN(test_pe_parse_valid);
    DS_RUN(test_pe_parse_malformed);
    DS_RUN(test_iat_resolver);
    DS_RUN(test_rebuild_roundtrip);
    DS_RUN(test_minidump);
    DS_RUN(test_overall_formula);
    DS_RUN(test_parser_fuzz);
    return ds_summary();
}
