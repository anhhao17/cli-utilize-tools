#include "capture.hpp"
#include "discovery.hpp"
#include "display.hpp"
#include "rtps_parser.hpp"
#include "rtps_types.hpp"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static capture::PcapCapture* g_cap     = nullptr;
static std::atomic<size_t>   g_pkt_cnt = 0;
static discovery::DiscoveryDB g_db;

/* Stops the capture loop on SIGINT or SIGTERM. */
static void signal_handler(int /*sig*/) {
    printf("\nInterrupted.\n");
    if (g_cap) g_cap->stop();
}

/* Prints command-line usage information to stderr. */
static void usage(const char* prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "\n"
            "Options:\n"
            "  -i <iface>    Network interface to capture on  (default: any)\n"
            "  -r <file>     Read from pcap file instead of live capture\n"
            "  -f <filter>   Custom BPF filter                (default: udp)\n"
            "  -n            Disable ANSI colors\n"
            "  -h            Show this help\n"
            "\n"
            "Examples:\n"
            "  sudo %s -i eth0\n"
            "  sudo %s -i any\n"
            "       %s -r capture.pcap\n"
            "\n"
            "Requires root / CAP_NET_RAW for live capture.\n",
            prog, prog, prog, prog);
}

/*
 * Called for every UDP packet delivered by the capture layer.
 * Attempts to parse the payload as RTPS. If the packet contains a SEDP
 * DATA submessage, the discovery DB is updated with the topic and type name.
 * Finally, the packet is printed via the display layer.
 */
static void on_packet(const capture::UDPPacket& udp) {
    if (udp.payload_len < rtps::RTPS_HEADER_SIZE) return;

    auto pkt_opt = rtps::RTPSParser::parse(udp.payload, udp.payload_len);
    if (!pkt_opt) return;

    ++g_pkt_cnt;
    const rtps::RTPSPacket& pkt = *pkt_opt;

    display::PacketEvent ev{udp, pkt, &g_db};

    std::string sedp_topic, sedp_type;
    rtps::GUID  sedp_guid{};

    for (const auto& sm : pkt.submsgs) {
        if (sm.id != rtps::SubmsgId::DATA) continue;

        auto ds_opt = rtps::RTPSParser::parseData(sm);
        if (!ds_opt) continue;
        const auto& ds = *ds_opt;

        bool is_sedp_pub = (ds.writer_id == rtps::entity_id::SEDP_PUB_WRITER);
        bool is_sedp_sub = (ds.writer_id == rtps::entity_id::SEDP_SUB_WRITER);

        if ((is_sedp_pub || is_sedp_sub) && ds.has_payload) {
            bool le = (ds.repr_id == rtps::REPR_PL_CDR_LE);

            bool parsed = rtps::RTPSParser::parsePlCdr(
                ds.payload, ds.payload_len, le,
                sedp_topic, sedp_type, sedp_guid);

            if (parsed && !sedp_topic.empty()) {
                if (sedp_guid.prefix == rtps::GuidPrefix{}) {
                    sedp_guid.prefix = pkt.guid_prefix;
                    sedp_guid.entity = ds.writer_id;
                }
                g_db.update(sedp_guid, sedp_topic, sedp_type, is_sedp_pub);

                ev.discovered_topic = &sedp_topic;
                ev.discovered_type  = &sedp_type;
            }
        }
    }

    display::printPacket(ev);
}

/* Entry point: parses CLI arguments, opens capture, installs signal handlers, runs loop. */
int main(int argc, char* argv[]) {
    std::string iface     = "any";
    std::string filter    = "udp";
    std::string pcap_file;
    bool        read_file = false;
    bool        color     = true;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            iface = argv[++i];
        } else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc) {
            pcap_file = argv[++i];
            read_file = true;
        } else if (strcmp(argv[i], "-f") == 0 && i + 1 < argc) {
            filter = argv[++i];
        } else if (strcmp(argv[i], "-n") == 0) {
            color = false;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    display::setColor(color);
    display::printBanner(read_file ? pcap_file : iface);

    const std::string& source = read_file ? pcap_file : iface;
    capture::PcapCapture cap(source, filter, read_file);

    if (!cap.open()) {
        fprintf(stderr, "Error opening capture: %s\n", cap.lastError().c_str());
        return 1;
    }

    cap.setCallback(on_packet);
    g_cap = &cap;

    signal(SIGINT,  signal_handler);
    signal(SIGTERM, signal_handler);

    cap.run();

    display::printSummary(g_db, g_pkt_cnt.load());
    return 0;
}
