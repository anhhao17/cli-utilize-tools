#pragma once

#include "capture.hpp"
#include "discovery.hpp"
#include "rtps_parser.hpp"
#include "rtps_types.hpp"

#include <optional>
#include <string>

namespace display {

struct PacketEvent {
    const capture::UDPPacket&     udp;
    const rtps::RTPSPacket&       rtps;
    const discovery::DiscoveryDB* db              = nullptr;
    const std::string*            discovered_topic = nullptr;
    const std::string*            discovered_type  = nullptr;
};

/* Enables or disables ANSI color output. */
void setColor(bool enabled);

/* Prints the startup banner with interface name. */
void printBanner(const std::string& iface);

/* Formats and prints a single captured RTPS packet with all its submessages. */
void printPacket(const PacketEvent& ev);

/* Prints a session summary with packet count and known endpoint count. */
void printSummary(const discovery::DiscoveryDB& db, size_t pkt_count);

}  // namespace display
