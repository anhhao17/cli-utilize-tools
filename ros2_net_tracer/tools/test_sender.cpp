#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

static constexpr uint16_t DEST_PORT = 7413;
static constexpr char     DEST_IP[] = "127.0.0.1";

static const uint8_t GUID_PREFIX[12] = {
    0xAA,0xBB,0xCC,0xDD, 0xEE,0xFF,0x00,0x11, 0x22,0x33,0x44,0x55
};

static const uint8_t SEDP_PUB_WRITER[4] = {0x00, 0x00, 0x03, 0xC2};
static const uint8_t SEDP_PUB_READER[4] = {0x00, 0x00, 0x03, 0xC7};
static const uint8_t USER_WRITER[4]     = {0x00, 0x00, 0x01, 0x03};
static const uint8_t UNKNOWN_READER[4]  = {0x00, 0x00, 0x00, 0x00};

/* Appends a single byte to the buffer. */
static void w8(std::vector<uint8_t>& b, uint8_t v) {
    b.push_back(v);
}

/* Appends a 16-bit value in little-endian byte order. */
static void w16le(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(v & 0xFF);
    b.push_back(v >> 8);
}

/* Appends a 32-bit value in little-endian byte order. */
static void w32le(std::vector<uint8_t>& b, uint32_t v) {
    b.push_back(v & 0xFF);
    b.push_back((v >>  8) & 0xFF);
    b.push_back((v >> 16) & 0xFF);
    b.push_back(v >> 24);
}

/* Appends n bytes from src into the buffer. */
static void wBytes(std::vector<uint8_t>& b, const uint8_t* src, size_t n) {
    b.insert(b.end(), src, src + n);
}

/* Pads the buffer with zeros until its size is a multiple of 4. */
static void pad4(std::vector<uint8_t>& b) {
    while (b.size() % 4 != 0) b.push_back(0x00);
}

/* Encodes a string as a CDR string: uint32 length (with null) + chars + null + padding. */
static void cdrString(std::vector<uint8_t>& val, const std::string& s) {
    uint32_t len = static_cast<uint32_t>(s.size()) + 1;
    w32le(val, len);
    for (char ch : s) w8(val, static_cast<uint8_t>(ch));
    w8(val, 0x00);
    pad4(val);
}

/* Appends a PL_CDR parameter: pid (2) + padded-length (2) + value bytes. */
static void plParam(std::vector<uint8_t>& pl, uint16_t pid,
                    const std::vector<uint8_t>& value) {
    size_t padded = (value.size() + 3) & ~size_t(3);
    w16le(pl, pid);
    w16le(pl, static_cast<uint16_t>(padded));
    pl.insert(pl.end(), value.begin(), value.end());
    while (pl.size() % 4 != 0) pl.push_back(0x00);
}

/* Appends the 20-byte RTPS packet header with magic, version, vendor, and GUID prefix. */
static void appendRtpsHeader(std::vector<uint8_t>& b) {
    w8(b,'R'); w8(b,'T'); w8(b,'P'); w8(b,'S');
    w8(b, 0x02); w8(b, 0x03);
    w8(b, 0x01); w8(b, 0x0F);
    wBytes(b, GUID_PREFIX, 12);
}

/* Builds an INFO_TS submessage with a zeroed timestamp. */
static std::vector<uint8_t> buildInfoTs() {
    std::vector<uint8_t> sm;
    w8(sm, 0x09);
    w8(sm, 0x01);
    w16le(sm, 8);
    w32le(sm, 0);
    w32le(sm, 0);
    return sm;
}

/*
 * Builds a DATA submessage.
 * repr_id must be written big-endian (per RTPS spec): 0x0001=CDR_LE, 0x0003=PL_CDR_LE.
 */
static std::vector<uint8_t> buildDataSubmsg(
        const uint8_t reader_id[4],
        const uint8_t writer_id[4],
        uint32_t      seq_num,
        uint16_t      repr_id,
        const std::vector<uint8_t>& payload) {

    std::vector<uint8_t> body;
    w16le(body, 0x0000);
    w16le(body, 0x0010);
    wBytes(body, reader_id, 4);
    wBytes(body, writer_id, 4);
    w32le(body, 0);
    w32le(body, seq_num);
    w8(body, repr_id >> 8);
    w8(body, repr_id & 0xFF);
    w16le(body, 0x0000);
    body.insert(body.end(), payload.begin(), payload.end());

    std::vector<uint8_t> sm;
    w8(sm, 0x15);
    w8(sm, 0x05);
    w16le(sm, static_cast<uint16_t>(body.size()));
    sm.insert(sm.end(), body.begin(), body.end());
    return sm;
}

/* Builds a HEARTBEAT submessage covering sequence numbers [first_sn, last_sn]. */
static std::vector<uint8_t> buildHeartbeat(
        const uint8_t reader_id[4],
        const uint8_t writer_id[4],
        uint32_t first_sn, uint32_t last_sn, uint32_t count) {

    std::vector<uint8_t> body;
    wBytes(body, reader_id, 4);
    wBytes(body, writer_id, 4);
    w32le(body, 0); w32le(body, first_sn);
    w32le(body, 0); w32le(body, last_sn);
    w32le(body, count);

    std::vector<uint8_t> sm;
    w8(sm, 0x07);
    w8(sm, 0x01);
    w16le(sm, static_cast<uint16_t>(body.size()));
    sm.insert(sm.end(), body.begin(), body.end());
    return sm;
}

/* Assembles a full RTPS packet from a list of pre-built submessage byte vectors. */
static std::vector<uint8_t> buildPacket(
        const std::vector<std::vector<uint8_t>>& submsgs) {
    std::vector<uint8_t> pkt;
    appendRtpsHeader(pkt);
    for (const auto& sm : submsgs) {
        pkt.insert(pkt.end(), sm.begin(), sm.end());
    }
    return pkt;
}

/*
 * Builds an SEDP publication announcement packet.
 * The PL_CDR payload contains PID_TOPIC_NAME, PID_TYPE_NAME, PID_ENDPOINT_GUID,
 * and PID_SENTINEL so the tracer can register the writer GUID in its discovery DB.
 */
static std::vector<uint8_t> buildSedpAnnouncement(const std::string& topic,
                                                   const std::string& type_name) {
    std::vector<uint8_t> pl;

    {
        std::vector<uint8_t> val;
        cdrString(val, topic);
        plParam(pl, 0x0005, val);
    }
    {
        std::vector<uint8_t> val;
        cdrString(val, type_name);
        plParam(pl, 0x0006, val);
    }
    {
        std::vector<uint8_t> val;
        wBytes(val, GUID_PREFIX, 12);
        wBytes(val, USER_WRITER, 4);
        plParam(pl, 0x005A, val);
    }

    w16le(pl, 0x0001);
    w16le(pl, 0x0000);

    auto data_sm = buildDataSubmsg(SEDP_PUB_READER, SEDP_PUB_WRITER, 1, 0x0003, pl);
    return buildPacket({data_sm});
}

/* Builds a user DATA packet with an INFO_TS and a CDR_LE encoded string payload. */
static std::vector<uint8_t> buildDataPacket(uint32_t seq, const std::string& msg) {
    std::vector<uint8_t> payload;
    cdrString(payload, msg);

    auto info_ts = buildInfoTs();
    auto data_sm = buildDataSubmsg(UNKNOWN_READER, USER_WRITER, seq, 0x0001, payload);
    return buildPacket({info_ts, data_sm});
}

/* Sends pkt over sock to dest and prints a status line with the byte count. */
static void send_pkt(int sock, const struct sockaddr_in& dest,
                     const std::vector<uint8_t>& pkt, const char* desc) {
    ssize_t n = sendto(sock, pkt.data(), pkt.size(), 0,
                       reinterpret_cast<const sockaddr*>(&dest), sizeof(dest));
    if (n < 0) {
        perror("sendto");
    } else {
        printf("[sent] %-50s  %4zd bytes\n", desc, n);
    }
}

/* Prints usage information for the test_sender binary. */
static void usage(const char* prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  -n <count>    Number of DATA packets to send  (default: 5)\n"
        "  -d <ms>       Delay between DATA packets in ms (default: 500)\n"
        "  -t <topic>    Topic name                       (default: /chatter)\n"
        "  -p <port>     Destination UDP port             (default: 7413)\n"
        "  -h            Show help\n"
        "\n"
        "Run the tracer first:\n"
        "  sudo ./ros2_net_tracer -i lo\n"
        "Then in another terminal:\n"
        "  ./test_sender\n",
        prog);
}

/* Parses arguments, opens a UDP socket, and sends SEDP + DATA + HEARTBEAT packets. */
int main(int argc, char* argv[]) {
    int         count     = 5;
    int         delay_ms  = 500;
    std::string topic     = "/chatter";
    std::string type_name = "std_msgs::msg::dds_::String_";
    uint16_t    port      = DEST_PORT;

    for (int i = 1; i < argc; i++) {
        if      (!strcmp(argv[i], "-n") && i+1<argc) count    = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-d") && i+1<argc) delay_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-t") && i+1<argc) topic    = argv[++i];
        else if (!strcmp(argv[i], "-p") && i+1<argc) port     = static_cast<uint16_t>(atoi(argv[++i]));
        else if (!strcmp(argv[i], "-h")) { usage(argv[0]); return 0; }
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); usage(argv[0]); return 1; }
    }

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port   = htons(port);
    inet_aton(DEST_IP, &dest.sin_addr);

    printf("ROS2 Net Tracer — Test Sender\n");
    printf("  Destination : %s:%u\n", DEST_IP, port);
    printf("  Topic       : %s\n", topic.c_str());
    printf("  Type        : %s\n", type_name.c_str());
    printf("  DATA count  : %d  (every %d ms)\n\n", count, delay_ms);

    printf("--- SEDP publication announcement ---\n");
    auto sedp = buildSedpAnnouncement(topic, type_name);
    char desc[128];
    snprintf(desc, sizeof(desc), "SEDP DATA  topic=%s", topic.c_str());
    send_pkt(sock, dest, sedp, desc);

    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    printf("\n--- DATA packets ---\n");
    for (int i = 1; i <= count; i++) {
        std::string msg = "Hello from ROS2 #" + std::to_string(i);
        auto pkt = buildDataPacket(static_cast<uint32_t>(i), msg);
        snprintf(desc, sizeof(desc), "DATA seq=%-4d  \"%s\"", i, msg.c_str());
        send_pkt(sock, dest, pkt, desc);
        if (i < count)
            std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
    }

    printf("\n--- HEARTBEAT ---\n");
    auto hb_sm  = buildHeartbeat(UNKNOWN_READER, USER_WRITER, 1,
                                 static_cast<uint32_t>(count), 1);
    auto hb_pkt = buildPacket({hb_sm});
    send_pkt(sock, dest, hb_pkt, "HEARTBEAT  seq 1..N");

    close(sock);
    printf("\nDone. Check the tracer output.\n");
    return 0;
}
