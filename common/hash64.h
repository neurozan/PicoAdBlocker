// The list hash of a domain name: FNV-1a 64 over the name read from the last
// character to the first, then the MurmurHash3 64-bit finalizer.
//
// Reading right to left means that, on reaching each dot, the running FNV
// value is already that of the parent domain to its right, so one pass
// yields the hashes of a name and all of its parents.
//
// FNV-1a alone leaves its top bits poorly mixed for the last bytes read,
// and the top bits choose the flash sector: with the PRO list the fullest
// sector held 611 domains instead of about 530. The finalizer is a
// bijection, so it spreads the values without adding collisions.
#pragma once

#include <stddef.h>
#include <stdint.h>

#define HASH64_OFFSET UINT64_C(14695981039346656037)
#define HASH64_PRIME UINT64_C(1099511628211)

static inline uint64_t hash64_step(uint64_t h, uint8_t c)
{
    return (h ^ c) * HASH64_PRIME;
}

static inline uint64_t hash64_mix(uint64_t h)
{
    h ^= h >> 33;
    h *= UINT64_C(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h *= UINT64_C(0xc4ceb9fe1a85ec53);
    h ^= h >> 33;
    return h;
}

// List hash of a whole name, as the list generator computes it.
uint64_t hash64_name(const char *name, size_t len);
