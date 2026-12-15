#include "hash64.h"

uint64_t hash64_name(const char *name, size_t len)
{
    uint64_t h = HASH64_OFFSET;
    while (len > 0) {
        h = hash64_step(h, (uint8_t)name[--len]);
    }
    return hash64_mix(h);
}
