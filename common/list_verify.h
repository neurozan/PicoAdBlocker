// Checks for the manifest and for single sectors. Hashing the sector with
// SHA-256 is left to the caller (the RP2350 has it in hardware), which then
// compares it with list_manifest_sector_sha().
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t count;          // domains in the whole list
    uint32_t list_id;        // LIST_ID_MINI or LIST_ID_PRO
    uint64_t build_time;     // seconds since 1970, when CI built it
    uint64_t source_version; // HaGeZi version, e.g. 202612051503
} list_manifest_t;

// Accepts only a manifest of exactly LIST_MANIFEST_SIZE bytes with a known
// magic, format, hash and sector count, and at least LIST_MIN_COUNT domains.
bool list_manifest_parse(const uint8_t *buf, size_t len,
                         list_manifest_t *out);

// The expected SHA-256 of sector `index`, inside a parsed manifest.
static inline const uint8_t *list_manifest_sector_sha(const uint8_t *manifest,
                                                      unsigned index)
{
    return manifest + 64u + (size_t)index * 32u;
}

// Structure of one sector: magic, index, count within capacity, keys
// strictly increasing, CRC. Used before writing a downloaded sector and at
// boot to find a sector left half-written by a power cut.
bool list_sector_valid(const uint8_t *sector, unsigned index);

// Entries in a sector that list_sector_valid() accepted.
static inline unsigned list_sector_count(const uint8_t *sector)
{
    return (unsigned)(sector[4] | (sector[5] << 8));
}

uint32_t list_crc32(uint32_t crc, const uint8_t *data, size_t len);
