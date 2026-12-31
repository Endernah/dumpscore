// SPDX-License-Identifier: MIT
//
// Generate the canonical synthetic snapshot directories under <out-root>:
//   <out-root>/leaky    intact headers, plaintext code, resolvable IAT, canary
//   <out-root>/sealed   wiped headers, high-entropy code, no imports, no canary
//   <out-root>/partial  intact headers, high-entropy code, no imports
#include <cstdio>
#include <filesystem>
#include <string>

#include "fixtures_lib.h"

int main(int argc, char** argv) {
    namespace fs = std::filesystem;
    const fs::path root = (argc > 1) ? fs::path(argv[1]) : fs::path("fixtures");

    std::error_code ec;
    fs::create_directories(root / "leaky", ec);
    fs::create_directories(root / "sealed", ec);
    fs::create_directories(root / "partial", ec);

    ds_fixtures::write_leaky(root / "leaky");
    ds_fixtures::write_sealed(root / "sealed");
    ds_fixtures::write_partial(root / "partial");

    std::printf("wrote fixtures to %s (leaky, sealed, partial)\n", root.string().c_str());
    return 0;
}
