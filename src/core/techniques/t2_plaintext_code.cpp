// SPDX-License-Identifier: MIT
//
// T2 plaintext_code
// -----------------
// Input : every executable (r-x) region in the snapshot.
// Method: split each region into 4 KiB pages; for each page compute Shannon
//         entropy and linearly decode it as x86-64, then classify the page as
//         plaintext-code / encrypted-or-packed / data (see classify_page).
// Output: exposure = percent of executable bytes classified plaintext-code.
//         A fully plaintext code section means a dumper reads real instructions
//         straight out of the image; a packed/encrypted section hides them.
#include <array>
#include <cstddef>

#include "dumpscore/disasm.h"
#include "dumpscore/entropy.h"
#include "dumpscore/technique.h"

namespace dumpscore {
namespace {

constexpr size_t kPageSize = 4096;

class PlaintextCode : public Technique {
  public:
    std::string id() const override {
        return "T2";
    }
    std::string name() const override {
        return "plaintext_code";
    }
    double weight() const override {
        return 1.0;
    }

    TechniqueResult run(const Snapshot& snap, const AnalyzeOptions&) const override {
        TechniqueResult r;
        r.id = id();
        r.name = name();
        r.weight = weight();

        uint64_t exec_bytes = 0;
        uint64_t plaintext_bytes = 0;
        uint64_t encrypted_bytes = 0;
        uint64_t data_bytes = 0;
        std::array<uint64_t, 8> entropy_hist{}; // bins [0,1)..[7,8]

        bool any_exec = false;
        for (const Region& region : snap.regions) {
            if (!region.executable() || region.data.empty()) {
                continue;
            }
            any_exec = true;
            const ByteView rv = region.view();
            for (size_t off = 0; off < rv.size(); off += kPageSize) {
                const size_t len = std::min(kPageSize, rv.size() - off);
                const ByteView page = rv.subview(off, len).value();
                const double entropy = shannon_entropy(page);
                const DisasmStats stats = linear_decode_x64(page);
                const PageClass klass = classify_page(entropy, stats);

                exec_bytes += len;
                switch (klass) {
                case PageClass::PlaintextCode:
                    plaintext_bytes += len;
                    break;
                case PageClass::EncryptedOrPacked:
                    encrypted_bytes += len;
                    break;
                case PageClass::Data:
                    data_bytes += len;
                    break;
                }

                size_t bin = static_cast<size_t>(entropy);
                if (bin > 7) {
                    bin = 7;
                }
                ++entropy_hist[bin];
            }
        }

        if (!any_exec || exec_bytes == 0) {
            r.skipped = true;
            r.summary = "skipped: no executable (r-x) bytes in the snapshot";
            return r;
        }

        r.exposure = 100.0 * static_cast<double>(plaintext_bytes) / static_cast<double>(exec_bytes);
        r.details["executable_bytes"] = exec_bytes;
        r.details["plaintext_bytes"] = plaintext_bytes;
        r.details["encrypted_or_packed_bytes"] = encrypted_bytes;
        r.details["data_bytes"] = data_bytes;
        nlohmann::json hist = nlohmann::json::array();
        for (uint64_t c : entropy_hist) {
            hist.push_back(c);
        }
        r.details["entropy_histogram"] = std::move(hist);

        if (r.exposure >= 75.0) {
            r.summary = "executable pages are mostly plaintext machine code";
        } else if (r.exposure >= 25.0) {
            r.summary = "executable pages are partly plaintext, partly packed/encrypted";
        } else {
            r.summary = "executable pages are mostly packed/encrypted (little plaintext code)";
        }
        return r;
    }
};

} // namespace

std::unique_ptr<Technique> make_plaintext_code() {
    return std::make_unique<PlaintextCode>();
}

} // namespace dumpscore
