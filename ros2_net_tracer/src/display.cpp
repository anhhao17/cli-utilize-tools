#include "display.hpp"

#include <arpa/inet.h>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace display {

static bool g_color = true;

static const char* COL_RESET  = "\033[0m";
static const char* COL_GRAY   = "\033[90m";
static const char* COL_GREEN  = "\033[32m";
static const char* COL_YELLOW = "\033[33m";
static const char* COL_CYAN   = "\033[36m";
static const char* COL_BLUE   = "\033[34m";
static const char* COL_MAGENTA= "\033[35m";
static const char* COL_BOLD   = "\033[1m";

/* Returns the color code if color is enabled, otherwise an empty string. */
static const char* c(const char* code) { return g_color ? code : ""; }

/* Enables or disables ANSI color sequences globally. */
void setColor(bool enabled) { g_color = enabled; }

/* Converts a network-byte-order IPv4 address to a dotted-decimal string. */
static std::string ipStr(uint32_t ip_net) {
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_net, buf, sizeof(buf));
    return buf;
}

/* Formats a 12-byte GUID prefix as three dot-separated hex groups. */
static std::string guidPrefixStr(const rtps::GuidPrefix& p) {
    char buf[36];
    snprintf(buf, sizeof(buf),
             "%02x%02x%02x%02x.%02x%02x%02x%02x.%02x%02x%02x%02x",
             p[0],p[1],p[2],p[3], p[4],p[5],p[6],p[7], p[8],p[9],p[10],p[11]);
    return buf;
}

/* Formats a 4-byte entity ID as "xxxxxx|xx". */
static std::string entityIdStr(const rtps::EntityId& e) {
    char buf[12];
    snprintf(buf, sizeof(buf), "%02x%02x%02x|%02x", e[0], e[1], e[2], e[3]);
    return buf;
}

/* Returns the ANSI color code appropriate for the given submessage type. */
static const char* submsgColor(rtps::SubmsgId id) {
    switch (id) {
        case rtps::SubmsgId::DATA:      return c(COL_GREEN);
        case rtps::SubmsgId::DATA_FRAG: return c(COL_GREEN);
        case rtps::SubmsgId::HEARTBEAT: return c(COL_YELLOW);
        case rtps::SubmsgId::ACKNACK:   return c(COL_CYAN);
        case rtps::SubmsgId::INFO_TS:   return c(COL_GRAY);
        case rtps::SubmsgId::INFO_DST:  return c(COL_GRAY);
        default:                        return c(COL_BLUE);
    }
}

/* Returns true if the entity ID belongs to an SEDP built-in endpoint. */
static bool isSedpEntity(const rtps::EntityId& eid) {
    return eid == rtps::entity_id::SEDP_PUB_WRITER ||
           eid == rtps::entity_id::SEDP_PUB_READER ||
           eid == rtps::entity_id::SEDP_SUB_WRITER ||
           eid == rtps::entity_id::SEDP_SUB_READER;
}

/* Returns true if the entity ID belongs to an SPDP built-in endpoint. */
static bool isSpdpEntity(const rtps::EntityId& eid) {
    return eid == rtps::entity_id::SPDP_WRITER ||
           eid == rtps::entity_id::SPDP_READER;
}

/* Returns a human-readable role label for well-known entity IDs, or nullptr. */
static const char* entityRole(const rtps::EntityId& eid) {
    if (eid == rtps::entity_id::SEDP_PUB_WRITER) return "SEDP-pub-writer";
    if (eid == rtps::entity_id::SEDP_PUB_READER) return "SEDP-pub-reader";
    if (eid == rtps::entity_id::SEDP_SUB_WRITER) return "SEDP-sub-writer";
    if (eid == rtps::entity_id::SEDP_SUB_READER) return "SEDP-sub-reader";
    if (eid == rtps::entity_id::SPDP_WRITER)     return "SPDP-writer";
    if (eid == rtps::entity_id::SPDP_READER)     return "SPDP-reader";
    return nullptr;
}

/*
 * Prints a full RTPS packet: timestamp, source/destination addresses,
 * GUID prefix, and one line per submessage with type-specific details.
 * DATA submessages resolve topic names via the discovery DB.
 */
void printPacket(const PacketEvent& ev) {
    const auto& pkt = ev.rtps;
    const auto& udp = ev.udp;

    struct tm tm_info{};
    time_t sec = udp.ts.tv_sec;
    localtime_r(&sec, &tm_info);
    char timebuf[32];
    strftime(timebuf, sizeof(timebuf), "%H:%M:%S", &tm_info);

    printf("%s[%s.%06ld]%s ",
           c(COL_GRAY), timebuf, static_cast<long>(udp.ts.tv_usec), c(COL_RESET));

    printf("%s%s:%-5u%s -> %s%s:%-5u%s  ",
           c(COL_BOLD), ipStr(udp.src_ip).c_str(), udp.src_port, c(COL_RESET),
           c(COL_BOLD), ipStr(udp.dst_ip).c_str(), udp.dst_port, c(COL_RESET));

    printf("RTPS %u.%u  guid=%s%s%s\n",
           pkt.version_major, pkt.version_minor,
           c(COL_MAGENTA), guidPrefixStr(pkt.guid_prefix).c_str(), c(COL_RESET));

    for (const auto& sm : pkt.submsgs) {
        printf("  %s%-16s%s flags=0x%02x  len=%-5u",
               submsgColor(sm.id), rtps::submsg_name(sm.id), c(COL_RESET),
               sm.flags, sm.length);

        if (sm.id == rtps::SubmsgId::DATA || sm.id == rtps::SubmsgId::DATA_FRAG) {
            auto ds_opt = rtps::RTPSParser::parseData(sm);
            if (ds_opt) {
                const auto& ds = *ds_opt;

                const char* wrole = entityRole(ds.writer_id);
                const char* rrole = entityRole(ds.reader_id);

                printf("  seq=%-8" PRId64, ds.seq_num);
                printf("  writer=%s%s%s",
                       c(COL_CYAN), entityIdStr(ds.writer_id).c_str(), c(COL_RESET));
                if (wrole) printf("(%s%s%s)", c(COL_YELLOW), wrole, c(COL_RESET));

                printf("  reader=%s%s%s",
                       c(COL_CYAN), entityIdStr(ds.reader_id).c_str(), c(COL_RESET));
                if (rrole) printf("(%s%s%s)", c(COL_YELLOW), rrole, c(COL_RESET));

                bool is_sedp = isSedpEntity(ds.writer_id) || isSedpEntity(ds.reader_id);
                bool is_spdp = isSpdpEntity(ds.writer_id) || isSpdpEntity(ds.reader_id);

                if (is_spdp) {
                    printf("  %s[SPDP participant discovery]%s", c(COL_YELLOW), c(COL_RESET));
                } else if (is_sedp) {
                    printf("  %s[SEDP endpoint discovery]%s", c(COL_YELLOW), c(COL_RESET));
                    if (ev.discovered_topic) {
                        printf("  topic=%s%s%s",
                               c(COL_GREEN), ev.discovered_topic->c_str(), c(COL_RESET));
                    }
                    if (ev.discovered_type) {
                        printf("  type=%s%s%s",
                               c(COL_BLUE), ev.discovered_type->c_str(), c(COL_RESET));
                    }
                } else {
                    rtps::GUID writer_guid{pkt.guid_prefix, ds.writer_id};
                    if (ev.db) {
                        auto info = ev.db->lookup(writer_guid);
                        if (info) {
                            printf("  %stopic=%s%s  type=%s%s%s",
                                   c(COL_GREEN), info->topic_name.c_str(), c(COL_RESET),
                                   c(COL_BLUE), info->type_name.c_str(), c(COL_RESET));
                        } else {
                            printf("  %s(topic unknown)%s", c(COL_GRAY), c(COL_RESET));
                        }
                    }
                    if (ds.has_payload) {
                        printf("  payload=%zu B", ds.payload_len);
                    }
                }
            }
        } else if (sm.id == rtps::SubmsgId::HEARTBEAT) {
            if (sm.body_len >= 8) {
                rtps::EntityId reader_id, writer_id;
                std::memcpy(reader_id.data(), sm.body,     4);
                std::memcpy(writer_id.data(),  sm.body + 4, 4);
                printf("  writer=%s%s%s  reader=%s%s%s",
                       c(COL_CYAN), entityIdStr(writer_id).c_str(), c(COL_RESET),
                       c(COL_CYAN), entityIdStr(reader_id).c_str(), c(COL_RESET));
            }
        } else if (sm.id == rtps::SubmsgId::ACKNACK) {
            if (sm.body_len >= 8) {
                rtps::EntityId reader_id, writer_id;
                std::memcpy(reader_id.data(), sm.body,     4);
                std::memcpy(writer_id.data(),  sm.body + 4, 4);
                printf("  reader=%s%s%s -> writer=%s%s%s",
                       c(COL_CYAN), entityIdStr(reader_id).c_str(), c(COL_RESET),
                       c(COL_CYAN), entityIdStr(writer_id).c_str(), c(COL_RESET));
            }
        }

        putchar('\n');
    }

    putchar('\n');
    fflush(stdout);
}

/* Prints total packets captured and number of known endpoints. */
void printSummary(const discovery::DiscoveryDB& db, size_t pkt_count) {
    printf("\n%s=== Session Summary ===%s\n", c(COL_BOLD), c(COL_RESET));
    printf("  Packets captured : %zu\n", pkt_count);
    printf("  Known endpoints  : %zu\n", db.size());
    printf("\n");
}

/* Prints the ASCII banner with interface name and capture mode. */
void printBanner(const std::string& iface) {
    printf("%s╔══════════════════════════════════════╗%s\n", c(COL_CYAN), c(COL_RESET));
    printf("%s║    ROS2 Network Tracer  (RTPS/DDS)   ║%s\n", c(COL_CYAN), c(COL_RESET));
    printf("%s╚══════════════════════════════════════╝%s\n", c(COL_CYAN), c(COL_RESET));
    printf("  Interface : %s%s%s\n", c(COL_BOLD), iface.c_str(), c(COL_RESET));
    printf("  Layer     : Network (libpcap + RTPS parser)\n");
    printf("  Filter    : UDP (all DDS/RTPS traffic)\n\n");
    fflush(stdout);
}

}  // namespace display
