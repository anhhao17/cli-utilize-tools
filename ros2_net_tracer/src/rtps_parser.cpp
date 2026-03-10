#include "rtps_parser.hpp"

#include <cstring>

namespace rtps {

/*
 * Validates the RTPS magic bytes, extracts the header fields and GUID prefix,
 * then iterates all submessages in the packet body.
 * Each submessage header is 4 bytes: id, flags, length (LE or BE per flag bit 0).
 * A length of 0 means the submessage extends to the end of the packet.
 */
std::optional<RTPSPacket> RTPSParser::parse(const uint8_t* data, size_t len) {
    if (len < RTPS_HEADER_SIZE) return std::nullopt;

    if (std::memcmp(data, RTPS_MAGIC, 4) != 0) return std::nullopt;

    RTPSPacket pkt{};
    pkt.version_major = data[4];
    pkt.version_minor = data[5];
    pkt.vendor_id     = static_cast<uint16_t>(data[6] << 8 | data[7]);
    std::memcpy(pkt.guid_prefix.data(), data + 8, 12);

    size_t offset = RTPS_HEADER_SIZE;

    while (offset + 4 <= len) {
        Submsg sm{};
        sm.id            = static_cast<SubmsgId>(data[offset]);
        sm.flags         = data[offset + 1];
        sm.little_endian = (sm.flags & 0x01) != 0;

        uint16_t raw_len;
        if (sm.little_endian) {
            raw_len = static_cast<uint16_t>(data[offset + 2]) |
                      (static_cast<uint16_t>(data[offset + 3]) << 8);
        } else {
            raw_len = (static_cast<uint16_t>(data[offset + 2]) << 8) |
                       static_cast<uint16_t>(data[offset + 3]);
        }
        sm.length = raw_len;

        size_t body_start   = offset + 4;
        size_t declared_end = (raw_len == 0) ? len : (body_start + raw_len);
        if (declared_end > len) declared_end = len;

        sm.body     = data + body_start;
        sm.body_len = (declared_end > body_start) ? (declared_end - body_start) : 0;

        pkt.submsgs.push_back(sm);

        offset = declared_end;
        if (raw_len == 0) break;
    }

    return pkt;
}

/*
 * Parses the body of a DATA submessage.
 * Layout: extraFlags(2) + octetsToInlineQos(2) + readerEntityId(4) +
 *         writerEntityId(4) + sequenceNumber(8) + [inlineQoS] + payload.
 * The serialized payload encapsulation header (repr_id + options, 4 bytes)
 * is always big-endian regardless of the submessage endian flag.
 */
std::optional<DataSubmsg> RTPSParser::parseData(const Submsg& sm) {
    if (sm.id != SubmsgId::DATA) return std::nullopt;
    if (sm.body_len < 20) return std::nullopt;

    ByteReader r(sm.body, sm.body_len, sm.little_endian);

    uint16_t extra_flags = 0;
    uint16_t octets_to_inline_qos = 0;
    r.read16(extra_flags);
    r.read16(octets_to_inline_qos);
    (void)extra_flags;

    DataSubmsg ds{};

    if (!r.readBytes(ds.reader_id.data(), 4)) return std::nullopt;
    if (!r.readBytes(ds.writer_id.data(), 4)) return std::nullopt;

    uint32_t sn_high = 0, sn_low = 0;
    if (!r.read32(sn_high)) return std::nullopt;
    if (!r.read32(sn_low))  return std::nullopt;
    ds.seq_num = (static_cast<int64_t>(static_cast<int32_t>(sn_high)) << 32) |
                  static_cast<int64_t>(sn_low);

    bool has_qos = (sm.flags & 0x02) != 0;
    if (has_qos) {
        if (octets_to_inline_qos > 16) {
            r.skip(octets_to_inline_qos - 16);
        }
    }

    bool has_data = (sm.flags & 0x04) != 0;
    bool has_key  = (sm.flags & 0x08) != 0;
    ds.has_payload = has_data || has_key;

    if (ds.has_payload) {
        if (r.remaining() < 4) return ds;
        uint16_t repr_id = 0, repr_opts = 0;
        ByteReader repr_r(r.ptr(), r.remaining(), false);
        repr_r.read16(repr_id);
        repr_r.read16(repr_opts);
        (void)repr_opts;

        ds.repr_id     = repr_id;
        ds.payload     = r.ptr() + 4;
        ds.payload_len = r.remaining() > 4 ? r.remaining() - 4 : 0;
    }

    return ds;
}

/*
 * Parses a PL_CDR parameter list from a SEDP DATA payload.
 * Iterates pid/length/value triplets until PID_SENTINEL is reached.
 * Extracts PID_TOPIC_NAME, PID_TYPE_NAME, and PID_ENDPOINT_GUID.
 * Returns true if at least one of those fields was successfully parsed.
 */
bool RTPSParser::parsePlCdr(const uint8_t* payload, size_t len,
                             bool           little_endian,
                             std::string&   topic_out,
                             std::string&   type_out,
                             GUID&          endpoint_guid_out) {
    ByteReader r(payload, len, little_endian);

    bool got_topic = false, got_type = false, got_guid = false;

    while (r.remaining() >= 4) {
        uint16_t pid = 0, plen = 0;
        if (!r.read16(pid)) break;
        if (!r.read16(plen)) break;

        if (pid == static_cast<uint16_t>(PID::SENTINEL)) break;
        if (pid == static_cast<uint16_t>(PID::PAD)) {
            if (plen > 0) r.skip(plen);
            continue;
        }

        if (r.remaining() < plen) break;

        if (pid == static_cast<uint16_t>(PID::TOPIC_NAME)) {
            ByteReader pr(r.ptr(), plen, little_endian);
            if (pr.readCdrString(topic_out)) got_topic = true;

        } else if (pid == static_cast<uint16_t>(PID::TYPE_NAME)) {
            ByteReader pr(r.ptr(), plen, little_endian);
            if (pr.readCdrString(type_out)) got_type = true;

        } else if (pid == static_cast<uint16_t>(PID::ENDPOINT_GUID)) {
            if (plen >= 16) {
                ByteReader pr(r.ptr(), plen, little_endian);
                pr.readBytes(endpoint_guid_out.prefix.data(), 12);
                pr.readBytes(endpoint_guid_out.entity.data(), 4);
                got_guid = true;
            }
        }

        r.skip(plen);
    }

    return got_topic || got_type || got_guid;
}

}  // namespace rtps
