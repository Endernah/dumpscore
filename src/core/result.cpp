// SPDX-License-Identifier: MIT
#include "dumpscore/result.h"

namespace dumpscore {

const char* status_name(Status s) {
    switch (s) {
    case Status::Ok:
        return "ok";
    case Status::InvalidArgument:
        return "invalid-argument";
    case Status::IoError:
        return "io-error";
    case Status::ParseError:
        return "parse-error";
    case Status::Unsupported:
        return "unsupported";
    }
    return "unknown";
}

} // namespace dumpscore
