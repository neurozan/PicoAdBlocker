// CRC-32 (IEEE 802.3, the zlib one). Pass 0 to start; pass the previous
// result to continue over more bytes.
#pragma once

#include <stddef.h>
#include <stdint.h>

uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len);
