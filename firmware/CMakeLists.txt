cmake_minimum_required(VERSION 3.13)

set(PICO_BOARD pico2_w CACHE STRING "Board")

if(NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/src/wifi_secrets.h)
    message(FATAL_ERROR "Copy firmware/src/wifi_secrets.example.h to "
                        "firmware/src/wifi_secrets.h and fill in your Wi-Fi.")
endif()
include(pico_sdk_import.cmake)

project(picoadblocker C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(PICOADBLOCKER_VERSION "0.3.0" CACHE STRING "Firmware version")

pico_sdk_init()

set(COMMON ${CMAKE_CURRENT_LIST_DIR}/../common)

add_executable(picoadblocker
    src/main.c
    src/net.c
    src/dns_server.c
    src/dns_tcp.c
    src/dns_engine.c
    src/dns_protocol.c
    src/rules.c
    src/http.c
    src/http_request.c
    src/web.c
    src/pages.c
    ${COMMON}/crc32.c
    ${COMMON}/hash64.c
    ${COMMON}/list_lookup.c
    ${COMMON}/list_verify.c
)
target_include_directories(picoadblocker PRIVATE src ${COMMON})
target_compile_options(picoadblocker PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(picoadblocker PRIVATE
    PICOADBLOCKER_VERSION="${PICOADBLOCKER_VERSION}"
    CYW43_HOST_NAME="picoadblocker"
    # The whole 4 KiB scratch bank for the core 0 stack, with an MPU guard
    # below it: an overflow faults (and the watchdog restarts) instead of
    # silently overwriting memory.
    PICO_STACK_SIZE=0x1000
    PICO_USE_STACK_GUARDS=1
)
target_link_libraries(picoadblocker
    pico_stdlib
    pico_cyw43_arch_lwip_poll
    pico_rand
    hardware_watchdog
)

# Logs on the USB serial port.
pico_enable_stdio_usb(picoadblocker 1)
pico_enable_stdio_uart(picoadblocker 0)
pico_add_extra_outputs(picoadblocker)

# The firmware must end where the list begins (src/flash_layout.h).
add_custom_command(TARGET picoadblocker POST_BUILD
    COMMAND ${CMAKE_COMMAND} -DBIN=$<TARGET_FILE_DIR:picoadblocker>/picoadblocker.bin
            -DMAX=0x200000 -P ${CMAKE_CURRENT_LIST_DIR}/check_size.cmake
    VERBATIM)
