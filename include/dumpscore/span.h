// SPDX-License-Identifier: MIT
#ifndef DUMPSCORE_SPAN_H
#define DUMPSCORE_SPAN_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <type_traits>
#include <vector>

namespace dumpscore {

/// A non-owning, bounds-checked view over a byte buffer.
///
/// Every accessor treats the requested offset and length as hostile: all
/// arithmetic is overflow-safe and any out-of-range request returns an empty
/// optional / false rather than reading out of bounds. This is the single
/// chokepoint through which all parsers touch untrusted snapshot bytes.
///
/// Endianness: dumpscore targets little-endian x86-64 PE images and runs on
/// little-endian hosts, so read<T>() is a raw memcpy. A big-endian host would
/// need byte swaps; that is out of scope (and asserted nowhere, documented
/// here).
class ByteView {
  public:
    ByteView() = default;
    ByteView(const uint8_t* data, size_t size) : data_(data), size_(size) {}
    explicit ByteView(const std::vector<uint8_t>& v) : data_(v.data()), size_(v.size()) {}

    const uint8_t* data() const {
        return data_;
    }
    size_t size() const {
        return size_;
    }
    bool empty() const {
        return size_ == 0;
    }

    /// True iff [offset, offset+len) lies fully within the view. Overflow-safe:
    /// never computes offset+len directly.
    bool in_bounds(size_t offset, size_t len) const {
        if (offset > size_) {
            return false;
        }
        return len <= size_ - offset;
    }

    /// Read a trivially-copyable little-endian value at offset, or nullopt.
    template <typename T>
    std::optional<T> read(size_t offset) const {
        static_assert(std::is_trivially_copyable<T>::value,
                      "ByteView::read<T> requires a trivially copyable T");
        if (!in_bounds(offset, sizeof(T))) {
            return std::nullopt;
        }
        T out{};
        std::memcpy(&out, data_ + offset, sizeof(T));
        return out;
    }

    std::optional<uint8_t> byte(size_t offset) const {
        return read<uint8_t>(offset);
    }

    /// A sub-view, or nullopt if it would escape the buffer.
    std::optional<ByteView> subview(size_t offset, size_t len) const {
        if (!in_bounds(offset, len)) {
            return std::nullopt;
        }
        return ByteView(data_ + offset, len);
    }

    /// Copy out len bytes at offset, or nullopt on overrun.
    std::optional<std::vector<uint8_t>> bytes(size_t offset, size_t len) const {
        if (!in_bounds(offset, len)) {
            return std::nullopt;
        }
        return std::vector<uint8_t>(data_ + offset, data_ + offset + len);
    }

  private:
    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
};

} // namespace dumpscore

#endif // DUMPSCORE_SPAN_H
