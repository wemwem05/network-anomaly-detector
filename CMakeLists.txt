cmake_minimum_required(VERSION 3.20)
project(network_anomaly_detector
    VERSION 0.1.0
    LANGUAGES CXX
)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
add_compile_options(-Wall -Wextra -Werror -Wpedantic)
find_path(PCAP_INCLUDE_DIR pcap/pcap.h REQUIRED)
find_library(PCAP_LIBRARY pcap REQUIRED)
find_library(NCURSES_LIBRARY ncurses REQUIRED)
add_executable(detector
    src/main.cpp
    src/packet_parser.cpp
    src/flow_table.cpp
    src/sharded_flow_table.cpp
    src/dashboard.cpp
)

target_include_directories(detector PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${PCAP_INCLUDE_DIR}
)

target_link_libraries(detector PRIVATE ${PCAP_LIBRARY} ${NCURSES_LIBRARY})
