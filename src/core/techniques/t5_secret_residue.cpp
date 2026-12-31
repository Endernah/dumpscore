// SPDX-License-Identifier: MIT
//
// T5 secret_residue
// -----------------
// Input : every region in the snapshot, plus the user's --canaries list.
// Method: for each canary, search all region bytes for it as raw/utf8, as
//         utf16le, and (when the canary is a hex string) as decoded bytes. Any
//         plaintext hit is a maximal leak. With no canaries, run a report-only
//         advisory pass that measures the fraction of non-executable memory that
//         looks like high-entropy constants (candidate keys/secrets).
// Output: exposure 100 on any canary hit (and details.canary_hit = true, which
//         forces the overall score to its ceiling). Otherwise the advisory
//         fraction, carried at a light weight that cannot dominate the overall.
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <string>
#include <vector>

#include "dumpscore/entropy.h"
#include "dumpscore/technique.h"

namespace dumpscore {
namespace {

constexpr size_t kAdvisoryWindow = 48;
constexpr double kAdvisoryEntropy = 7.0;

std::vector<uint8_t> as_bytes(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

std::vector<uint8_t> as_utf16le(const std::string& s) {
    std::vector<uint8_t> out;
    out.reserve(s.size() * 2);
    for (char c : s) {
        out.push_back(static_cast<uint8_t>(c));
        out.push_back(0);
    }
    return out;
}

// Decode a hex string ("deadbeef", "DE AD BE EF", "0xdeadbeef") to bytes, or
// nullopt if it is not clean hex.
std::optional<std::vector<uint8_t>> as_hex(const std::string& s) {
    std::string h;
    for (char c : s) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            continue;
        }
        h.push_back(c);
    }
    if (h.size() >= 2 && h[0] == '0' && (h[1] == 'x' || h[1] == 'X')) {
        h = h.substr(2);
    }
    if (h.empty() || (h.size() % 2) != 0) {
        return std::nullopt;
    }
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    };
    std::vector<uint8_t> out;
    out.reserve(h.size() / 2);
    for (size_t i = 0; i < h.size(); i += 2) {
        const int hi = nib(h[i]);
        const int lo = nib(h[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::optional<size_t> find_bytes(const std::vector<uint8_t>& hay,
                                 const std::vector<uint8_t>& needle) {
    if (needle.empty() || needle.size() > hay.size()) {
        return std::nullopt;
    }
    const auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end());
    if (it == hay.end()) {
        return std::nullopt;
    }
    return static_cast<size_t>(it - hay.begin());
}

class SecretResidue : public Technique {
  public:
    std::string id() const override {
        return "T5";
    }
    std::string name() const override {
        return "secret_residue";
    }
    double weight() const override {
        return 0.25;
    }

    TechniqueResult run(const Snapshot& snap, const AnalyzeOptions& opts) const override {
        TechniqueResult r;
        r.id = id();
        r.name = name();
        r.weight = weight();
        r.details["canary_hit"] = false;

        if (!opts.canaries.empty()) {
            nlohmann::json hits = nlohmann::json::array();
            for (const std::string& canary : opts.canaries) {
                struct Form {
                    const char* label;
                    std::vector<uint8_t> bytes;
                };
                std::vector<Form> forms;
                forms.push_back({"utf8", as_bytes(canary)});
                forms.push_back({"utf16le", as_utf16le(canary)});
                if (auto hx = as_hex(canary)) {
                    forms.push_back({"hex", std::move(*hx)});
                }
                for (const Region& region : snap.regions) {
                    for (const Form& f : forms) {
                        if (auto at = find_bytes(region.data, f.bytes)) {
                            nlohmann::json hit;
                            hit["canary"] = canary;
                            hit["encoding"] = f.label;
                            hit["region_base"] = region.base;
                            hit["offset"] = *at;
                            hits.push_back(std::move(hit));
                        }
                    }
                }
            }
            r.details["hits"] = hits;
            r.details["canary_count"] = opts.canaries.size();
            if (!hits.empty()) {
                r.exposure = 100.0;
                r.details["canary_hit"] = true;
                r.summary = "plaintext canary found in the dump (" + std::to_string(hits.size()) +
                            " hit(s)) -- maximal secret leak";
            } else {
                r.exposure = 0.0;
                r.summary = "no canary strings found in the dump";
            }
            return r;
        }

        // Advisory, report-only pass (no canaries supplied).
        uint64_t windows = 0;
        uint64_t high_entropy = 0;
        for (const Region& region : snap.regions) {
            if (region.executable() || region.data.empty()) {
                continue; // skip code; high entropy there is expected (packing)
            }
            const ByteView bv = region.view();
            for (size_t off = 0; off + kAdvisoryWindow <= bv.size(); off += kAdvisoryWindow) {
                const ByteView w = bv.subview(off, kAdvisoryWindow).value();
                ++windows;
                if (shannon_entropy(w) >= kAdvisoryEntropy) {
                    ++high_entropy;
                }
            }
        }
        r.details["advisory"] = true;
        r.details["windows_scanned"] = windows;
        r.details["high_entropy_windows"] = high_entropy;
        r.exposure = windows
                         ? 100.0 * static_cast<double>(high_entropy) / static_cast<double>(windows)
                         : 0.0;
        r.summary = "advisory: no canaries given; " + std::to_string(high_entropy) + "/" +
                    std::to_string(windows) + " non-code windows look like high-entropy constants";
        return r;
    }
};

} // namespace

std::unique_ptr<Technique> make_secret_residue() {
    return std::make_unique<SecretResidue>();
}

} // namespace dumpscore
