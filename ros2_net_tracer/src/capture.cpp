#include "capture.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pcap/pcap.h>

#include <cstring>
#include <stdexcept>

static constexpr int DLT_EN10MB_VAL    = 1;
static constexpr int DLT_LINUX_SLL_VAL = 113;
static constexpr int DLT_RAW_VAL       = 101;
static constexpr int DLT_NULL_VAL      = 0;

namespace capture {

#pragma pack(push, 1)
struct IPv4Header {
    uint8_t  ihl_version;
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
};

struct UDPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
};
#pragma pack(pop)

static constexpr uint8_t PROTO_UDP = 17;

/* Initializes source, filter string, and file-mode flag. */
PcapCapture::PcapCapture(const std::string& interface,
                         const std::string& filter,
                         bool               read_file)
    : source_(interface), filter_(filter), read_file_(read_file) {}

/* Closes the pcap handle if open. */
PcapCapture::~PcapCapture() {
    if (handle_) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

/* Opens pcap handle (live or offline), detects link type, applies BPF filter. */
bool PcapCapture::open() {
    char errbuf[PCAP_ERRBUF_SIZE] = {};

    if (read_file_) {
        handle_ = pcap_open_offline(source_.c_str(), errbuf);
    } else {
        handle_ = pcap_open_live(source_.c_str(), 65535, 1, 100, errbuf);
    }

    if (!handle_) {
        error_ = errbuf;
        return false;
    }

    datalink_ = pcap_datalink(handle_);

    if (!filter_.empty()) {
        struct bpf_program fp{};
        if (pcap_compile(handle_, &fp, filter_.c_str(), 0, PCAP_NETMASK_UNKNOWN) < 0) {
            error_ = pcap_geterr(handle_);
            return false;
        }
        if (pcap_setfilter(handle_, &fp) < 0) {
            error_ = pcap_geterr(handle_);
            pcap_freecode(&fp);
            return false;
        }
        pcap_freecode(&fp);
    }

    return true;
}

/* Stores the user-provided callback for later invocation per packet. */
void PcapCapture::setCallback(PacketCallback cb) {
    callback_ = std::move(cb);
}

/* Runs pcap_loop until EOF, error, or stop() is called. */
bool PcapCapture::run() {
    if (!handle_) {
        error_ = "handle not opened";
        return false;
    }
    int ret = pcap_loop(handle_, 0,
                        PcapCapture::pcap_handler,
                        reinterpret_cast<unsigned char*>(this));
    return (ret == 0 || ret == PCAP_ERROR_BREAK);
}

/* Signals pcap_loop to exit on the next iteration. */
void PcapCapture::stop() {
    if (handle_) pcap_breakloop(handle_);
}

/* Static libpcap callback; casts user pointer and delegates to process(). */
void PcapCapture::pcap_handler(unsigned char*            user,
                                const struct pcap_pkthdr* hdr,
                                const unsigned char*      pkt) {
    reinterpret_cast<PcapCapture*>(user)->process(hdr, pkt);
}

/*
 * Strips the link-layer header based on detected datalink type,
 * validates the IPv4 and UDP headers, then calls the user callback
 * with a UDPPacket pointing at the raw UDP payload.
 */
void PcapCapture::process(const struct pcap_pkthdr* hdr,
                           const unsigned char*      pkt) {
    if (!callback_) return;

    const uint8_t* data    = pkt;
    size_t         datalen = hdr->caplen;

    uint16_t ether_type = 0;

    if (datalink_ == DLT_EN10MB_VAL) {
        if (datalen < 14) return;
        ether_type = ntohs(*reinterpret_cast<const uint16_t*>(data + 12));
        data    += 14;
        datalen -= 14;
        if (ether_type == 0x8100) {
            if (datalen < 4) return;
            ether_type = ntohs(*reinterpret_cast<const uint16_t*>(data + 2));
            data    += 4;
            datalen -= 4;
        }
    } else if (datalink_ == DLT_LINUX_SLL_VAL) {
        if (datalen < 16) return;
        ether_type = ntohs(*reinterpret_cast<const uint16_t*>(data + 14));
        data    += 16;
        datalen -= 16;
    } else if (datalink_ == DLT_NULL_VAL) {
        if (datalen < 4) return;
        uint32_t af = *reinterpret_cast<const uint32_t*>(data);
        ether_type  = (af == 2) ? 0x0800 : 0;
        data    += 4;
        datalen -= 4;
    } else if (datalink_ == DLT_RAW_VAL) {
        ether_type = 0x0800;
    } else {
        return;
    }

    if (ether_type != 0x0800) return;

    if (datalen < sizeof(IPv4Header)) return;
    const auto* ip = reinterpret_cast<const IPv4Header*>(data);
    uint8_t ihl = (ip->ihl_version & 0x0F) * 4;
    if (ihl < sizeof(IPv4Header)) return;
    if (ip->protocol != PROTO_UDP) return;
    if (datalen < ihl) return;
    data    += ihl;
    datalen -= ihl;

    if (datalen < sizeof(UDPHeader)) return;
    const auto* udp = reinterpret_cast<const UDPHeader*>(data);
    data    += sizeof(UDPHeader);
    datalen -= sizeof(UDPHeader);

    UDPPacket pkt_info{};
    pkt_info.ts          = hdr->ts;
    pkt_info.src_ip      = ip->src_ip;
    pkt_info.dst_ip      = ip->dst_ip;
    pkt_info.src_port    = ntohs(udp->src_port);
    pkt_info.dst_port    = ntohs(udp->dst_port);
    pkt_info.payload     = data;
    pkt_info.payload_len = datalen;
    pkt_info.wire_len    = hdr->len;

    callback_(pkt_info);
}

}  // namespace capture
