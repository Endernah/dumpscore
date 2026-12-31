// SPDX-License-Identifier: MIT
//
// Minimal, dependency-free test harness. Each test executable defines test
// functions, runs them from main(), and returns ds_summary() as its exit code.
#ifndef DUMPSCORE_TESTS_TEST_UTIL_H
#define DUMPSCORE_TESTS_TEST_UTIL_H

#include <cstdio>
#include <string>

namespace dstest {
inline int g_checks = 0;
inline int g_failures = 0;
} // namespace dstest

#define DS_CHECK(cond)                                                                             \
    do {                                                                                           \
        ++dstest::g_checks;                                                                        \
        if (!(cond)) {                                                                             \
            ++dstest::g_failures;                                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                   \
        }                                                                                          \
    } while (0)

#define DS_CHECK_MSG(cond, msg)                                                                    \
    do {                                                                                           \
        ++dstest::g_checks;                                                                        \
        if (!(cond)) {                                                                             \
            ++dstest::g_failures;                                                                  \
            std::fprintf(stderr, "FAIL %s:%d: %s (%s)\n", __FILE__, __LINE__, #cond,               \
                         std::string(msg).c_str());                                                \
        }                                                                                          \
    } while (0)

#define DS_RUN(fn)                                                                                 \
    do {                                                                                           \
        std::fprintf(stderr, "[run] %s\n", #fn);                                                   \
        fn();                                                                                      \
    } while (0)

inline int ds_summary() {
    std::fprintf(stderr, "checks=%d failures=%d\n", dstest::g_checks, dstest::g_failures);
    return dstest::g_failures ? 1 : 0;
}

#endif // DUMPSCORE_TESTS_TEST_UTIL_H
