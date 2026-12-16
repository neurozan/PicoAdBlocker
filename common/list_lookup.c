#include "list_lookup.h"

#include "hash64.h"
#include "list_format.h"

bool list_contains_hash(const uint8_t *copy, uint64_t hash)
{
    const unsigned index = list_sector_of(hash);
    // The keys are in the list's order: read them all, about 570 of them
    // (3 KiB through XIP, a fraction of a millisecond).
    const uint8_t *entry = list_data(copy, index);
    const uint8_t *end = entry + list_count(copy, index) * LIST_ENTRY_SIZE;
    const uint64_t key = list_key_of(hash);
    for (; entry < end; entry += LIST_ENTRY_SIZE) {
        if (list_rd40(entry) == key) {
            return true;
        }
    }
    return false;
}

bool list_contains_domain_or_parent(const uint8_t *copy, const char *name,
                                    size_t len)
{
    uint64_t h = HASH64_OFFSET;
    unsigned dots = 0;

    for (size_t i = len; i-- > 0;) {
        if (name[i] == '.') {
            // h is now the hash of name[i + 1..]; test it only if that
            // parent is not a single label (a top-level domain).
            if (dots > 0 && list_contains_hash(copy, hash64_mix(h))) {
                return true;
            }
            ++dots;
        }
        h = hash64_step(h, (uint8_t)name[i]);
    }
    return dots > 0 && list_contains_hash(copy, hash64_mix(h));
}
