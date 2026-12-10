// libFuzzer target: arbitrary bytes as a manifest, as a sector, as the
// sector a lookup reads and as a name to look up. The lookup trusts any sector whose header looks
// valid (count within capacity), so it must stay inside the sector even
// when the keys are not sorted. The sector under test is the last one of
// the image, so a read past its end leaves the buffer and ASan stops it.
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
    static uint8_t *image;
    if (!image) {
        image = malloc(LIST_IMAGE_SIZE);
        memset(image, 0xFF, LIST_IMAGE_SIZE); // an erased flash
    }
    const unsigned last = LIST_SECTOR_COUNT - 1u;
    uint8_t *sector = image + (size_t)last * LIST_SECTOR_SIZE;

    list_manifest_t info;
    (void)list_manifest_parse(data, size, &info);

    memset(sector, 0xFF, LIST_SECTOR_SIZE);
    memcpy(sector, data, size < LIST_SECTOR_SIZE ? size : LIST_SECTOR_SIZE);
    (void)list_sector_valid(sector, last);

    // Make the header acceptable to the lookup, keep the keys as given.
    memcpy(sector, "HZSE", 4);
    sector[6] = (uint8_t)last;
    sector[7] = (uint8_t)(last >> 8);
    if (size >= 2) {
        const unsigned count = (data[0] | (data[1] << 8)) %
                               (LIST_SECTOR_CAPACITY + 1u);
        sector[4] = (uint8_t)count;
        sector[5] = (uint8_t)(count >> 8);
    }
    for (size_t i = 0; i + 8 <= size && i < 64; i += 8) {
        uint64_t key;
        memcpy(&key, data + i, sizeof key);
        const uint64_t hash = ((uint64_t)last << (64u - LIST_SECTOR_BITS)) |
                              (key >> LIST_SECTOR_BITS);
        (void)list_contains_hash(image, NULL, hash);
    }

    // The whole input as a name: any bytes, dots anywhere, any length.
    (void)list_contains_domain_or_parent(image, NULL, (const char *)data,
                                         size);
    return 0;
}
