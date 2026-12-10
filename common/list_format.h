// Layout of the published block list. The same bytes are written by
// tools/build_list.py, checked by the host tools and read in place by the
// firmware, so every constant lives here and nowhere else.
//
// Image (.img): LIST_SECTOR_COUNT sectors of LIST_SECTOR_SIZE bytes, exactly
// what the list area of the flash holds. A domain's 64-bit hash picks its
// sector with the top LIST_SECTOR_BITS bits; the sector stores the next
// LIST_KEY_BITS bits as a sorted array of LIST_ENTRY_SIZE-byte keys.
//
// Sector:   0..3   magic "HZSE"
//           4..5   count, entries in this sector (<= LIST_SECTOR_CAPACITY)
//           6..7   index of this sector
//           8..11  CRC-32 (IEEE) of bytes 0..7 followed by the entries
//           12..15 0xFF
//           16..   count keys, 5 bytes each, strictly increasing; rest 0xFF
//
// Manifest (.man): 0..3 magic "HZBM", 4..5 format, 6..7 hash, 8..11 count,
//           12..15 list_id, 16..23 build_time, 24..31 source_version,
//           32..33 sector count, 34..63 zero, then one SHA-256 per sector.
//
// All integers are little-endian.
#pragma once

#include <stdint.h>

#define LIST_SECTOR_SIZE 4096u
#define LIST_SECTOR_BITS 9u
#define LIST_SECTOR_COUNT (1u << LIST_SECTOR_BITS)
#define LIST_IMAGE_SIZE (LIST_SECTOR_SIZE * LIST_SECTOR_COUNT)

#define LIST_KEY_BITS 40u
#define LIST_ENTRY_SIZE 5u
#define LIST_SECTOR_HEADER 16u
#define LIST_SECTOR_CAPACITY \
    ((LIST_SECTOR_SIZE - LIST_SECTOR_HEADER) / LIST_ENTRY_SIZE)

#define LIST_MANIFEST_HEADER 64u
#define LIST_SHA256_SIZE 32u
#define LIST_MANIFEST_SIZE \
    (LIST_MANIFEST_HEADER + LIST_SECTOR_COUNT * LIST_SHA256_SIZE)

#define LIST_FORMAT 2u
#define LIST_HASH_FNV1A64_RTL 2u // see hash64.h
#define LIST_MIN_COUNT 1000u

#define LIST_ID_MINI 1u
#define LIST_ID_PRO 2u

static inline unsigned list_sector_of(uint64_t hash)
{
    return (unsigned)(hash >> (64u - LIST_SECTOR_BITS));
}

static inline uint64_t list_key_of(uint64_t hash)
{
    return (hash >> (64u - LIST_SECTOR_BITS - LIST_KEY_BITS)) &
           ((UINT64_C(1) << LIST_KEY_BITS) - 1u);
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
