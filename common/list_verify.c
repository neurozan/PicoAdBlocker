#include "list_verify.h"

#include <string.h>

#include "crc32.h"
#include "list_format.h"

static bool header_valid(const uint8_t *copy)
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

bool list_copy_valid(const uint8_t *copy)
{
    if (!header_valid(copy)) {
        return false;
    }
    for (unsigned i = 0; i < LIST_SECTOR_COUNT; ++i) {
        if (crc32_update(0, list_data(copy, i),
                         list_count(copy, i) * LIST_ENTRY_SIZE) !=
            list_crc(copy, i)) {
            return false;
        }
    }
    return true;
}

int list_newer_copy(const uint8_t *a, const uint8_t *b)
{
    // The newer header first; the other copy is read through only if the
    // newer one is damaged.
    const int first = header_valid(b) &&
                      (!header_valid(a) || list_rd32(b + 4) > list_rd32(a + 4));
    const uint8_t *const copies[2] = {a, b};
    if (list_copy_valid(copies[first])) {
        return first;
    }
    return list_copy_valid(copies[!first]) ? !first : -1;
}
