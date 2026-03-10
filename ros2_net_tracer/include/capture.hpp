#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <sys/time.h>

struct pcap;
typedef struct pcap pcap_t;
struct pcap_pkthdr;

namespace capture {

struct UDPPacket {
    struct timeval ts;
    uint32_t       src_ip;
    uint32_t       dst_ip;
    uint16_t       src_port;
    uint16_t       dst_port;
    const uint8_t* payload;
    size_t         payload_len;
    uint32_t       wire_len;
};

using PacketCallback = std::function<void(const UDPPacket&)>;

/*
 * Wraps libpcap for live interface capture or offline pcap file replay.
 * Strips link-layer headers and delivers raw UDP payloads via callback.
 */
class PcapCapture {
public:
    /* Opens capture on the given interface name or pcap file path. */
    explicit PcapCapture(const std::string& interface,
                         const std::string& filter = "udp",
                         bool               read_file = false);

    ~PcapCapture();

    PcapCapture(const PcapCapture&)            = delete;
    PcapCapture& operator=(const PcapCapture&) = delete;

    /* Opens the pcap handle and applies the BPF filter. Returns false on error. */
    bool open();

    /* Sets the callback invoked for each decoded UDP packet. */
    void setCallback(PacketCallback cb);

    /* Starts the capture loop. Blocks until stop() is called or EOF. */
    bool run();

    /* Breaks the capture loop. */
    void stop();

    /* Returns the last error string set by libpcap. */
    const std::string& lastError() const { return error_; }

private:
    /* Static libpcap callback; dispatches to process(). */
    static void pcap_handler(unsigned char* user,
                             const struct pcap_pkthdr* hdr,
                             const unsigned char* pkt);

    /* Strips link-layer and IP headers, then calls the user callback. */
    void process(const struct pcap_pkthdr* hdr, const unsigned char* pkt);

    std::string    source_;
    std::string    filter_;
    bool           read_file_;
    pcap_t*        handle_   = nullptr;
    int            datalink_ = 0;
    PacketCallback callback_;
    std::string    error_;
};

}  // namespace capture
