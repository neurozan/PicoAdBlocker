// Layout of the block list in the flash. The board builds it (list_build.c)
// and reads it in place (list_lookup.c); tests/reference.py builds the same
// bytes, so every constant lives here and nowhere else.
//
// The flash holds two copies (A and B, see flash_layout.h). An update
// builds the copy not in use while the other keeps answering, and writes
// its header last: a copy is valid when its header and every data sector
// check out (list_verify.h), and the valid copy with the higher sequence
// number is the one in use.
//
// Copy: one header sector, then LIST_SECTOR_COUNT data sectors.
//
// A domain's 64-bit hash picks its sector from its top 24 bits and gives
// its key from its low 40 bits. A data sector holds its keys, 5 bytes
// each, in the order the names came in the list (the board writes each one
// as it arrives); the rest of the sector is 0xFF. A lookup reads them all.
//
// Header:   0..3     magic "HZL2"
//           4..7     sequence number of this copy
//           8..15    the list's version, e.g. 202612141130 (0 if none)
//           16..     per data sector: count (2 bytes) and CRC-32 (IEEE)
//                    of its count * 5 bytes of keys (4 bytes)
//           then     CRC-32 of all the bytes before it
//           rest     0xFF
//
// All integers are little-endian.
#pragma once

#include <stddef.h>
#include <stdint.h>

#define LIST_SECTOR_SIZE 4096u
#define LIST_SECTOR_COUNT 416u
#define LIST_COPY_SIZE (LIST_SECTOR_SIZE * (1u + LIST_SECTOR_COUNT))

#define LIST_KEY_BITS 40u
#define LIST_ENTRY_SIZE 5u
#define LIST_SECTOR_CAPACITY (LIST_SECTOR_SIZE / LIST_ENTRY_SIZE) // 819

#define LIST_HEADER_TABLE 16u // the per-sector table
#define LIST_HEADER_ROW 6u
#define LIST_HEADER_CRC (LIST_HEADER_TABLE + LIST_HEADER_ROW * LIST_SECTOR_COUNT)
#define LIST_HEADER_SIZE (LIST_HEADER_CRC + 4u)

// A download with fewer names is not the list (an error page, say).
#define LIST_MIN_COUNT 1000u

static inline unsigned list_sector_of(uint64_t hash)
{
    return (unsigned)(((hash >> LIST_KEY_BITS) * LIST_SECTOR_COUNT) >> 24);
}

static inline uint64_t list_key_of(uint64_t hash)
{
    return hash & ((UINT64_C(1) << LIST_KEY_BITS) - 1u);
}

static inline uint16_t list_rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static inline uint32_t list_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t list_rd40(const uint8_t *p)
{
    return (uint64_t)list_rd32(p) | ((uint64_t)p[4] << 32);
}

static inline uint64_t list_rd64(const uint8_t *p)
{
    return (uint64_t)list_rd32(p) | ((uint64_t)list_rd32(p + 4) << 32);
}

// Data sector `index` of a copy, and its row in the header.
static inline const uint8_t *list_data(const uint8_t *copy, unsigned index)
{
    return copy + (size_t)(1u + index) * LIST_SECTOR_SIZE;
}

static inline unsigned list_count(const uint8_t *copy, unsigned index)
{
    return list_rd16(copy + LIST_HEADER_TABLE + LIST_HEADER_ROW * index);
}

static inline uint32_t list_crc(const uint8_t *copy, unsigned index)
{
    return list_rd32(copy + LIST_HEADER_TABLE + LIST_HEADER_ROW * index + 2u);
}
