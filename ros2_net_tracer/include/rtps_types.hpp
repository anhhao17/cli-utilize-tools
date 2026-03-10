#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace rtps {

static constexpr uint8_t RTPS_MAGIC[4] = {'R', 'T', 'P', 'S'};
static constexpr size_t  RTPS_HEADER_SIZE = 20;

enum class SubmsgId : uint8_t {
    PAD            = 0x01,
    ACKNACK        = 0x06,
    HEARTBEAT      = 0x07,
    GAP            = 0x08,
    INFO_TS        = 0x09,
    INFO_SRC       = 0x0c,
    INFO_REPLY_IP4 = 0x0d,
    INFO_DST       = 0x0e,
    INFO_REPLY     = 0x0f,
    NACK_FRAG      = 0x12,
    HEARTBEAT_FRAG = 0x13,
    DATA           = 0x15,
    DATA_FRAG      = 0x16,
    UNKNOWN        = 0xFF,
};

/* Returns the string name of an RTPS submessage ID. */
inline const char* submsg_name(SubmsgId id) {
    switch (id) {
        case SubmsgId::PAD:            return "PAD";
        case SubmsgId::ACKNACK:        return "ACKNACK";
        case SubmsgId::HEARTBEAT:      return "HEARTBEAT";
        case SubmsgId::GAP:            return "GAP";
        case SubmsgId::INFO_TS:        return "INFO_TS";
        case SubmsgId::INFO_SRC:       return "INFO_SRC";
        case SubmsgId::INFO_REPLY_IP4: return "INFO_REPLY_IP4";
        case SubmsgId::INFO_DST:       return "INFO_DST";
        case SubmsgId::INFO_REPLY:     return "INFO_REPLY";
        case SubmsgId::NACK_FRAG:      return "NACK_FRAG";
        case SubmsgId::HEARTBEAT_FRAG: return "HEARTBEAT_FRAG";
        case SubmsgId::DATA:           return "DATA";
        case SubmsgId::DATA_FRAG:      return "DATA_FRAG";
        default:                       return "UNKNOWN";
    }
}

static constexpr uint16_t REPR_CDR_BE    = 0x0000;
static constexpr uint16_t REPR_CDR_LE    = 0x0001;
static constexpr uint16_t REPR_PL_CDR_BE = 0x0002;
static constexpr uint16_t REPR_PL_CDR_LE = 0x0003;

using GuidPrefix = std::array<uint8_t, 12>;
using EntityId   = std::array<uint8_t, 4>;

struct GUID {
    GuidPrefix prefix;
    EntityId   entity;

    /* Returns true if both prefix and entity are equal. */
    bool operator==(const GUID& o) const {
        return prefix == o.prefix && entity == o.entity;
    }
};

namespace entity_id {
    static constexpr EntityId SPDP_WRITER     = {0x00, 0x01, 0x00, 0xC2};
    static constexpr EntityId SPDP_READER     = {0x00, 0x01, 0x00, 0xC7};
    static constexpr EntityId SEDP_PUB_WRITER = {0x00, 0x00, 0x03, 0xC2};
    static constexpr EntityId SEDP_PUB_READER = {0x00, 0x00, 0x03, 0xC7};
    static constexpr EntityId SEDP_SUB_WRITER = {0x00, 0x00, 0x04, 0xC2};
    static constexpr EntityId SEDP_SUB_READER = {0x00, 0x00, 0x04, 0xC7};
}

enum class PID : uint16_t {
    PAD               = 0x0000,
    SENTINEL          = 0x0001,
    TOPIC_NAME        = 0x0005,
    TYPE_NAME         = 0x0006,
    RELIABILITY       = 0x001A,
    UNICAST_LOCATOR   = 0x002F,
    MULTICAST_LOCATOR = 0x0030,
    PARTICIPANT_GUID  = 0x0050,
    ENDPOINT_GUID     = 0x005A,
    PROPERTY_LIST     = 0x0059,
};

struct Submsg {
    SubmsgId       id;
    uint8_t        flags;
    bool           little_endian;
    uint16_t       length;
    const uint8_t* body;
    size_t         body_len;
};

struct DataSubmsg {
    EntityId       reader_id;
    EntityId       writer_id;
    int64_t        seq_num;
    bool           has_payload;
    uint16_t       repr_id;
    const uint8_t* payload;
    size_t         payload_len;
};

struct RTPSPacket {
    uint8_t             version_major;
    uint8_t             version_minor;
    uint16_t            vendor_id;
    GuidPrefix          guid_prefix;
    std::vector<Submsg> submsgs;
};

struct EndpointRecord {
    GUID        guid;
    std::string topic_name;
    std::string type_name;
    bool        is_publisher;
};

}  // namespace rtps
