// libFuzzer target: arbitrary bytes as the downloaded list, fed in pieces
// of every size. Every page must be written once, onto erased flash inside
// its sector, and the finished copy must pass the board's own checks.
//
//   make build/fuzz_build && build/fuzz_build -max_total_time=60
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "list_build.h"
#include "list_format.h"
#include "list_verify.h"

static uint8_t *s_copy;

static void write_flash(unsigned sector, size_t offset,
                        const uint8_t page[LIST_BUILD_PAGE])
{
    if (sector >= LIST_SECTOR_COUNT || offset % LIST_BUILD_PAGE != 0 ||
        offset + LIST_BUILD_PAGE > LIST_SECTOR_SIZE) {
        abort();
    }
    uint8_t *at = s_copy + (size_t)(1u + sector) * LIST_SECTOR_SIZE + offset;
    for (size_t i = 0; i < LIST_BUILD_PAGE; ++i) {
        if (at[i] != 0xFF) {
            abort(); // written twice
        }
    }
    memcpy(at, page, LIST_BUILD_PAGE);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static list_build_t b;
    if (!s_copy) {
        s_copy = malloc(LIST_COPY_SIZE);
    }
    if (size < 1) {
        return 0;
    }
    const size_t chunk = 1u + data[0] % 64u; // the size of each network piece
    ++data;
    --size;

    memset(s_copy, 0xFF, LIST_COPY_SIZE);
    list_build_begin(&b, write_flash);
    for (size_t i = 0; i < size; i += chunk) {
        list_build_feed(&b, data + i, size - i < chunk ? size - i : chunk);
    }
    list_build_end(&b);
    list_build_header(&b, 1, s_copy);
    if (!list_header_valid(s_copy)) {
        abort();
    }
    for (unsigned i = 0; i < LIST_SECTOR_COUNT; ++i) {
        if (!list_sector_valid(s_copy, i)) {
            abort();
        }
    }
    return 0;
}
