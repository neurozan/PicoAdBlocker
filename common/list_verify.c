#include "list_verify.h"

#include <string.h>

#include "crc32.h"
#include "list_format.h"

bool list_header_valid(const uint8_t *copy)
{
    if (memcmp(copy, "HZL2", 4) != 0 ||
        crc32_update(0, copy, LIST_HEADER_CRC) !=
            list_rd32(copy + LIST_HEADER_CRC)) {
        return false;
    }
    for (unsigned i = 0; i < LIST_SECTOR_COUNT; ++i) {
        if (list_count(copy, i) > LIST_SECTOR_CAPACITY) {
            return false;
        }
    }
    return true;
}

int list_newer_copy(const uint8_t *a, const uint8_t *b)
{
    const bool va = list_header_valid(a), vb = list_header_valid(b);
    if (va && vb) {
        return list_rd32(b + 4) > list_rd32(a + 4) ? 1 : 0;
    }
    return va ? 0 : vb ? 1 : -1;
}

bool list_sector_valid(const uint8_t *copy, unsigned index)
{
    return crc32_update(0, list_data(copy, index),
                        list_count(copy, index) * LIST_ENTRY_SIZE) ==
           list_crc(copy, index);
}
