cmake_minimum_required(VERSION 3.16)
project(ros2_net_tracer VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED libpcap)

add_executable(ros2_net_tracer
    src/main.cpp
    src/capture.cpp
    src/rtps_parser.cpp
    src/discovery.cpp
    src/display.cpp
)

target_include_directories(ros2_net_tracer PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${PCAP_INCLUDE_DIRS}
)

target_link_libraries(ros2_net_tracer PRIVATE ${PCAP_LIBRARIES})

target_compile_options(ros2_net_tracer PRIVATE
    -Wall -Wextra -Wpedantic
)

# ── Test sender (no libpcap dependency) ──────────────────────────────────────
add_executable(test_sender tools/test_sender.cpp)
target_compile_options(test_sender PRIVATE -Wall -Wextra -Wpedantic)

install(TARGETS ros2_net_tracer DESTINATION bin)
