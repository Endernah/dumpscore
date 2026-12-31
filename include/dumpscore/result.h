// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_RESULT_H
#define DUMPSCORE_RESULT_H

#include <optional>
#include <string>
#include <utility>

namespace dumpscore {

/// Error categories used across the portable core. The core never throws across
/// its public boundary; it returns a Result<T> or a bare Status instead, and the
/// CLI maps these to exit codes and messages.
enum class Status {
    Ok,
    InvalidArgument,
    IoError,
    ParseError,
    Unsupported,
};

const char* status_name(Status s);

struct Error {
    Status status = Status::Ok;
    std::string message;
};

/// A value-or-error container with no exceptions. An engaged value means
/// success; otherwise error() describes the failure.
template <typename T>
class Result {
  public:
    Result(T value) : value_(std::move(value)) {}
    Result(Error err) : error_(std::move(err)) {}

    static Result fail(Status s, std::string msg) {
        return Result(Error{s, std::move(msg)});
    }

    bool ok() const {
        return value_.has_value();
    }
    explicit operator bool() const {
        return ok();
    }

    T& value() {
        return *value_;
    }
    const T& value() const {
        return *value_;
    }
    T value_or(T fallback) const {
        return value_ ? *value_ : std::move(fallback);
    }

    const Error& error() const {
        return error_;
    }
    Status status() const {
        return value_ ? Status::Ok : error_.status;
    }
    const std::string& message() const {
        return error_.message;
    }

  private:
    std::optional<T> value_;
    Error error_;
};

} // namespace dumpscore

#endif // DUMPSCORE_RESULT_H
