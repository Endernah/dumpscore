// SPDX-License-Identifier: MIT
//
// T6 entry_timing
// ---------------
// Input : the snapshot's pre-entry flag (target.captured_before_entry) and its
//         executable regions.
// Method: when the snapshot was captured BEFORE the module's entry point ran
//         (the worst case in the threat model -- the attacker freezes the
//         process before any unpacking/decryption stub executes), reuse the T2
//         plaintext-code classifier to report whether the r-x regions were
//         ALREADY plaintext at that moment. If there is no pre-entry
//         information the technique is skipped.
// Output: exposure = percent of executable bytes already plaintext pre-entry,
//         or skipped when no pre-entry snapshot is available.
#include <algorithm>
#include <cstddef>

#include "dumpscore/disasm.h"
#include "dumpscore/entropy.h"
#include "dumpscore/technique.h"

namespace dumpscore {
namespace {

constexpr size_t kPageSize = 4096;

class EntryTiming : public Technique {
  public:
    std::string id() const override {
        return "T6";
    }
    std::string name() const override {
        return "entry_timing";
    }
    double weight() const override {
        return 0.25;
    }

    TechniqueResult run(const Snapshot& snap, const AnalyzeOptions&) const override {
        TechniqueResult r;
        r.id = id();
        r.name = name();
        r.weight = weight();

        if (!snap.target.captured_before_entry) {
            r.skipped = true;
            r.summary = "skipped: no pre-entry snapshot (captured_before_entry = false)";
            return r;
        }

        uint64_t exec_bytes = 0;
        uint64_t plaintext_bytes = 0;
        for (const Region& region : snap.regions) {
            if (!region.executable() || region.data.empty()) {
                continue;
            }
            const ByteView rv = region.view();
            for (size_t off = 0; off < rv.size(); off += kPageSize) {
                const size_t len = std::min(kPageSize, rv.size() - off);
                const ByteView page = rv.subview(off, len).value();
                exec_bytes += len;
                if (classify_page(shannon_entropy(page), linear_decode_x64(page)) ==
                    PageClass::PlaintextCode) {
                    plaintext_bytes += len;
                }
            }
        }

        if (exec_bytes == 0) {
            r.skipped = true;
            r.summary = "skipped: pre-entry snapshot has no executable regions";
            return r;
        }

        r.exposure = 100.0 * static_cast<double>(plaintext_bytes) / static_cast<double>(exec_bytes);
        r.details["pre_entry"] = true;
        r.details["executable_bytes"] = exec_bytes;
        r.details["plaintext_bytes"] = plaintext_bytes;

        if (r.exposure >= 75.0) {
            r.summary =
                "worst case: code was already plaintext BEFORE entry (no runtime unpacking)";
        } else if (r.exposure >= 25.0) {
            r.summary = "some code already plaintext before entry";
        } else {
            r.summary = "code was still packed/encrypted at the pre-entry snapshot";
        }
        return r;
    }
};

} // namespace

std::unique_ptr<Technique> make_entry_timing() {
    return std::make_unique<EntryTiming>();
}

} // namespace dumpscore
