// libFuzzer target: arbitrary bytes as a header, as the data sector a
// lookup reads, and as a name to look up. A lookup reads any sector the
// valid bitmap holds, with a count within capacity; it must stay inside
// the sector. The sector under test is the last of the copy, so a read
// past its end leaves the buffer and ASan stops it.
//
//   make build/fuzz_list && build/fuzz_list -max_total_time=60
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "list_format.h"
#include "list_lookup.h"
#include "list_verify.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t *copy;
    if (!copy) {
        copy = malloc(LIST_COPY_SIZE);
    }
    memset(copy, 0xFF, LIST_COPY_SIZE); // an erased flash
    const size_t n = size < LIST_SECTOR_SIZE ? size : LIST_SECTOR_SIZE;

    // The bytes as a header.
    memcpy(copy, data, n);
    (void)list_header_valid(copy);
    (void)list_newer_copy(copy, copy);

    // The bytes as the last data sector, with a count within capacity.
    const unsigned last = LIST_SECTOR_COUNT - 1u;
    memset(copy, 0xFF, LIST_SECTOR_SIZE);
    memcpy((uint8_t *)list_data(copy, last), data, n);
    const unsigned count =
        size >= 2 ? (data[0] | (data[1] << 8)) % (LIST_SECTOR_CAPACITY + 1u)
                  : 0;
    uint8_t *row = copy + LIST_HEADER_TABLE + LIST_HEADER_ROW * last;
    row[0] = (uint8_t)count;
    row[1] = (uint8_t)(count >> 8);
    (void)list_sector_valid(copy, last);

    uint32_t valid[LIST_VALID_WORDS] = {0};
    valid[last / 32u] |= UINT32_C(1) << (last % 32u);
    for (size_t i = 0; i + 8 <= size && i < 64; i += 8) {
        uint64_t key;
        memcpy(&key, data + i, sizeof key);
        // A hash in the last sector: top 24 bits near the top.
        const uint64_t hash = (UINT64_C(0xFFFFFF) << LIST_KEY_BITS) |
                              list_key_of(key);
        (void)list_contains_hash(copy, valid, hash);
    }

    // The whole input as a name: any bytes, dots anywhere, any length.
    (void)list_contains_domain_or_parent(copy, valid, (const char *)data,
                                         size);
    return 0;
}
