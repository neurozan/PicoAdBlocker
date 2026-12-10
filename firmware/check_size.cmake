# cmake -DBIN=file.bin -DMAX=0x200000 -P check_size.cmake
file(SIZE "${BIN}" size)
math(EXPR max "${MAX}")
math(EXPR percent "100 * ${size} / ${max}")
if(size GREATER max)
    message(FATAL_ERROR "Firmware is ${size} bytes; it must stay below ${max}")
endif()
message(STATUS "Firmware: ${size} of ${max} bytes (${percent}%)")
