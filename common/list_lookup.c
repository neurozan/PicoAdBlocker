#include "list_lookup.h"

#include "hash64.h"
#include "list_format.h"

static const uint8_t k_sector_magic[4] = {'H', 'Z', 'S', 'E'};

_Static_assert(LIST_VALID_WORDS * 32u == LIST_SECTOR_COUNT,
               "one valid bit per sector");

bool list_contains_hash(const uint8_t *image, const uint32_t *valid,
                        uint64_t hash)
{
    const unsigned index = list_sector_of(hash);
    const uint8_t *sector = image + (size_t)index * LIST_SECTOR_SIZE;

    if ((valid && !(valid[index / 32u] & (UINT32_C(1) << (index % 32u)))) ||
        sector[0] != k_sector_magic[0] || sector[1] != k_sector_magic[1] ||
        sector[2] != k_sector_magic[2] || sector[3] != k_sector_magic[3] ||
        list_rd16(sector + 6) != index) {
        return false;
    }
    const size_t count = list_rd16(sector + 4);
    if (count == 0 || count > LIST_SECTOR_CAPACITY) {
        return false;
    }

    // Keys are uniform over [0, 2^40), so the key itself says roughly where
    // it sits. Start there and step towards it: with the PRO list that is
    // about 7 entries on average (some 35 bytes read in a row), 43 at most.
    // key < 2^40 and count < 2^10, so the product fits in 64 bits.
    const uint8_t *entries = sector + LIST_SECTOR_HEADER;
    const uint64_t key = list_key_of(hash);
    size_t pos = (size_t)((key * count) >> LIST_KEY_BITS);
    uint64_t value = list_rd40(entries + pos * LIST_ENTRY_SIZE);

    if (value < key) {
        while (++pos < count) {
            value = list_rd40(entries + pos * LIST_ENTRY_SIZE);
            if (value >= key) {
                return value == key;
            }
        }
        return false;
    }
    while (value > key) {
        if (pos == 0) {
            return false;
        }
        --pos;
        value = list_rd40(entries + pos * LIST_ENTRY_SIZE);
    }
    return value == key;
}

bool list_contains_domain_or_parent(const uint8_t *image,
                                    const uint32_t *valid,
                                    const char *name, size_t len)
{
    uint64_t h = HASH64_OFFSET;
    unsigned dots = 0;

    for (size_t i = len; i-- > 0;) {
        if (name[i] == '.') {
            // h is now the hash of name[i + 1..]; test it only if that
            // parent is not a single label (a top-level domain).
            if (dots > 0 &&
                list_contains_hash(image, valid, hash64_mix(h))) {
                return true;
            }
            ++dots;
        }
        h = hash64_step(h, (uint8_t)name[i]);
    }
    return dots > 0 && list_contains_hash(image, valid, hash64_mix(h));
}
