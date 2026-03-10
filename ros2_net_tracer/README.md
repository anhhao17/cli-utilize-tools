# ROS2 Utility Tools

A collection of standalone C++ utilities for ROS2 development and debugging.

---

## ros2_net_tracer

A **network-layer ROS2 message tracer** that captures and decodes DDS/RTPS traffic
using libpcap. Works without any ROS2 installation — runs on any machine on the
network that can see the traffic.

### Architecture

```
┌─────────────────────────────────────────────────┐
│                  Capture Layer                  │
│   libpcap → filter UDP → raw packet bytes       │
└────────────────────┬────────────────────────────┘
                     ↓
┌─────────────────────────────────────────────────┐
│               RTPS Parser Layer                 │
│  Parse RTPS header → submessages → GUIDs        │
│  Maintain discovery state (GUID → topic map)    │
└────────────────────┬────────────────────────────┘
                     ↓
┌─────────────────────────────────────────────────┐
│             Correlation Layer                   │
│  GUID → Node name (via /rosout or discovery)    │
│  Entity → Topic name + type                     │
│  Track latency, frequency, packet size          │
└────────────────────┬────────────────────────────┘
                     ↓
┌─────────────────────────────────────────────────┐
│              Output Layer                       │
│  CLI live view / pcap file / JSON log           │
└─────────────────────────────────────────────────┘
```

### How it works

ROS2 uses DDS (Data Distribution Service) as its middleware, which sends messages
over UDP using the **RTPS** (Real-Time Publish-Subscribe) wire protocol.

`ros2_net_tracer` captures raw UDP packets with libpcap and parses the RTPS protocol
to show:

- Which participant (GUID) sent each message
- Which topic is being published (resolved from SEDP discovery traffic)
- The message type, sequence number, and payload size
- SPDP/SEDP discovery handshakes between nodes

### Dependencies

```bash
sudo apt install libpcap-dev
```

### Build

```bash
cd ros2_net_tracer
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Debug
make -j$(nproc)
```

### Usage

```bash
# Live capture on a specific interface (requires root)
sudo ./build/ros2_net_tracer -i eth0

# Capture on all interfaces
sudo ./build/ros2_net_tracer -i any

# Read from a saved pcap file (no root needed)
./build/ros2_net_tracer -r capture.pcap

# Custom BPF filter (e.g. only traffic from one host)
sudo ./build/ros2_net_tracer -i eth0 -f "udp and host 192.168.1.10"

# Disable ANSI colors (useful for log files)
sudo ./build/ros2_net_tracer -i eth0 -n
```

### Sample output

```
[12:34:56.789123] 192.168.1.10:45678 -> 192.168.1.20:7412   RTPS 2.3  guid=a1b2c3d4.e5f6a7b8.c9d0e1f2
  DATA             flags=0x05  len=312    seq=1042      writer=00000003|c2(SEDP-pub-writer)  [SEDP endpoint discovery]  topic=/chatter  type=std_msgs::msg::dds_::String_

[12:34:56.801456] 192.168.1.20:7413 -> 192.168.1.10:45678   RTPS 2.3  guid=f0e1d2c3.b4a59687.76543210
  HEARTBEAT        flags=0x01  len=28     writer=00000000|c2  reader=00000000|c7

[12:34:56.950001] 192.168.1.10:45679 -> 192.168.1.20:7413   RTPS 2.3  guid=a1b2c3d4.e5f6a7b8.c9d0e1f2
  DATA             flags=0x05  len=48     seq=1043      writer=01000000|c2  reader=00000000|c7
    topic=/chatter  type=std_msgs::msg::dds_::String_  payload=24 B
```

### File structure

```
ros2_net_tracer/
├── CMakeLists.txt
├── include/
│   ├── rtps_types.hpp     # RTPS structs, entity IDs, PID constants
│   ├── capture.hpp        # libpcap wrapper interface
│   ├── rtps_parser.hpp    # ByteReader + RTPSParser
│   └── discovery.hpp      # Thread-safe GUID→topic database
└── src/
    ├── capture.cpp        # Ethernet/SLL/loopback stripping, UDP decode
    ├── rtps_parser.cpp    # RTPS header, submessage, DATA, PL_CDR parsing
    ├── discovery.cpp      # Endpoint registry (updated from SEDP)
    ├── display.cpp        # ANSI color terminal output
    └── main.cpp           # CLI entry point, packet callback
```

### Notes

- Requires `root` or `CAP_NET_RAW` capability for live capture
- Works on same-machine loopback (`-i lo`) and across machines on the same network
- Topic names are resolved automatically once SEDP discovery packets are seen
- To save traffic for offline analysis: `tcpdump -i eth0 -w capture.pcap udp`
