#pragma once

#include "rtps_types.hpp"

#include <cstdint>
#include <cstring>
#include <optional>

namespace rtps {

/*
 * Reads bytes sequentially from a fixed buffer with configurable endianness.
 * All multi-byte reads respect the little_endian flag set at construction.
 */
class ByteReader {
public:
    ByteReader(const uint8_t* data, size_t len, bool little_endian = true)
        : data_(data), len_(len), pos_(0), le_(little_endian) {}

    bool ok()  const { return pos_ <= len_; }
    bool eof() const { return pos_ >= len_; }

    /* Returns bytes remaining from current position to end of buffer. */
    size_t remaining() const { return (pos_ <= len_) ? (len_ - pos_) : 0; }

    size_t pos() const { return pos_; }

    /* Returns pointer to current read position. */
    const uint8_t* ptr() const { return data_ + pos_; }

    /* Advances position by n bytes without reading. */
    void skip(size_t n) { pos_ += n; }

    /* Advances position to the next n-byte aligned boundary. */
    void align(size_t n) {
        size_t rem = pos_ % n;
        if (rem) pos_ += (n - rem);
    }

    /* Reads one byte. Returns false if buffer is exhausted. */
    bool read8(uint8_t& v) {
        if (remaining() < 1) return false;
        v = data_[pos_++];
        return true;
    }

    /* Reads a 16-bit integer respecting the endianness flag. */
    bool read16(uint16_t& v) {
        if (remaining() < 2) return false;
        if (le_) {
            v = static_cast<uint16_t>(data_[pos_]) |
                (static_cast<uint16_t>(data_[pos_ + 1]) << 8);
        } else {
            v = (static_cast<uint16_t>(data_[pos_]) << 8) |
                static_cast<uint16_t>(data_[pos_ + 1]);
        }
        pos_ += 2;
        return true;
    }

    /* Reads a 32-bit integer respecting the endianness flag. */
    bool read32(uint32_t& v) {
        if (remaining() < 4) return false;
        if (le_) {
            v = static_cast<uint32_t>(data_[pos_])        |
               (static_cast<uint32_t>(data_[pos_ + 1]) << 8)  |
               (static_cast<uint32_t>(data_[pos_ + 2]) << 16) |
               (static_cast<uint32_t>(data_[pos_ + 3]) << 24);
        } else {
            v = (static_cast<uint32_t>(data_[pos_])     << 24) |
               (static_cast<uint32_t>(data_[pos_ + 1]) << 16) |
               (static_cast<uint32_t>(data_[pos_ + 2]) << 8)  |
                static_cast<uint32_t>(data_[pos_ + 3]);
        }
        pos_ += 4;
        return true;
    }

    /* Reads a 64-bit integer respecting the endianness flag. */
    bool read64(uint64_t& v) {
        uint32_t lo, hi;
        if (le_) {
            if (!read32(lo)) return false;
            if (!read32(hi)) return false;
        } else {
            if (!read32(hi)) return false;
            if (!read32(lo)) return false;
        }
        v = (static_cast<uint64_t>(hi) << 32) | lo;
        return true;
    }

    /* Reads a CDR-encoded string: uint32 length (including null) followed by chars. */
    bool readCdrString(std::string& out) {
        align(4);
        uint32_t len = 0;
        if (!read32(len)) return false;
        if (remaining() < len) return false;
        out.assign(reinterpret_cast<const char*>(data_ + pos_),
                   len > 0 ? len - 1 : 0);
        pos_ += len;
        return true;
    }

    /* Copies n bytes into dst. Returns false if insufficient data remains. */
    bool readBytes(uint8_t* dst, size_t n) {
        if (remaining() < n) return false;
        std::memcpy(dst, data_ + pos_, n);
        pos_ += n;
        return true;
    }

    /* Switches the endianness used for subsequent multi-byte reads. */
    void setEndian(bool le) { le_ = le; }

private:
    const uint8_t* data_;
    size_t         len_;
    size_t         pos_;
    bool           le_;
};

/*
 * Parses raw RTPS wire-format packets.
 * All methods are static; no state is held between calls.
 */
class RTPSParser {
public:
    /* Parses an RTPS packet from raw bytes. Returns nullopt if magic is missing. */
    static std::optional<RTPSPacket> parse(const uint8_t* data, size_t len);

    /* Parses the body of a DATA submessage into a DataSubmsg struct. */
    static std::optional<DataSubmsg> parseData(const Submsg& sm);

    /*
     * Parses a PL_CDR parameter list (used by SEDP discovery DATA payloads).
     * Extracts topic name, type name, and endpoint GUID when present.
     * Returns true if at least one field was found.
     */
    static bool parsePlCdr(const uint8_t* payload, size_t len,
                           bool little_endian,
                           std::string& topic_out,
                           std::string& type_out,
                           GUID& endpoint_guid_out);
};

}  // namespace rtps
