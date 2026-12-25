#include "flash_store.h"

#include <stdio.h>
#include <string.h>

#include "dns_engine.h"
#include "flash_layout.h"
#include "hardware/flash.h"
#include "list_build.h"
#include "list_verify.h"
#include "pico/flash.h"

static const uint32_t s_offset[2] = {FLASH_COPY_A, FLASH_COPY_B};
static int s_active = -1; // the copy in use, -1 for none
static unsigned s_erase;   // the next sector erase_next() looks at

static const uint8_t *copy(int c)
{
    return (const uint8_t *)(XIP_BASE + s_offset[c]);
}

// The copy an update rebuilds: the one not in use.
static int target(void)
{
    return s_active == 0 ? 1 : 0;
}

// Makes copy c, already checked valid, the one in use; -1 for none.
static void use(int c)
{
    s_active = c;
    s_erase = 0;
    dns_engine_set_list(c >= 0 ? copy(c) : NULL);
}

void flash_store_init(void)
{
    use(list_newer_copy(copy(0), copy(1)));
    printf("list: copy %c, %lu domains\n",
           s_active < 0 ? '-' : 'A' + s_active,
           (unsigned long)flash_store_domains());
}

bool flash_store_has_list(void)
{
    return s_active >= 0;
}

uint32_t flash_store_domains(void)
{
    uint32_t n = 0;
    for (unsigned i = 0; s_active >= 0 && i < LIST_SECTOR_COUNT; ++i) {
        n += list_count(copy(s_active), i);
    }
    return n;
}

uint64_t flash_store_version(void)
{
    return s_active < 0 ? 0 : list_rd64(copy(s_active) + 8);
}

typedef struct {
    uint32_t offset;
    const uint8_t *data; // in RAM; NULL to erase
    size_t len;
} flash_op_t;

// Runs with interrupts off and core 1 stopped. flash_range_* run from RAM and turn XIP back
// on (and flush its cache) before they return.
static void run_op(void *param)
{
    const flash_op_t *op = param;
    if (op->data) {
        flash_range_program(op->offset, op->data, op->len);
    } else {
        flash_range_erase(op->offset, LIST_SECTOR_SIZE);
    }
}

static void op(uint32_t offset, const uint8_t *data, size_t len)
{
    flash_op_t args = {offset, data, len};
    // Cannot fail: core 1 is ready to be stopped since dot_start(). A write
    // that went wrong shows in the CRCs.
    (void)flash_safe_execute(run_op, &args, UINT32_MAX);
}

// True if every byte of the sector reads 0xFF, as an erase leaves it.
static bool blank(const uint8_t *sector)
{
    for (unsigned i = 0; i < LIST_SECTOR_SIZE; ++i) {
        if (sector[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

bool flash_store_erase_next(void)
{
    if (s_erase > LIST_SECTOR_COUNT) {
        s_erase = 0; // done; the next update starts over
        return false;
    }
    const uint32_t at = s_erase++ * LIST_SECTOR_SIZE;
    if (!blank(copy(target()) + at)) {
        op(s_offset[target()] + at, NULL, 0);
    }
    return true;
}

_Static_assert(LIST_BUILD_PAGE == FLASH_PAGE_SIZE, "the builder fills pages");

void flash_store_write(unsigned sector, size_t offset,
                       const uint8_t page[LIST_BUILD_PAGE])
{
    op(s_offset[target()] + (1u + sector) * LIST_SECTOR_SIZE +
           (uint32_t)offset,
       page, LIST_BUILD_PAGE);
}

uint32_t flash_store_next_seq(void)
{
    return s_active < 0 ? 1u : list_rd32(copy(s_active) + 4) + 1u;
}

bool flash_store_commit(const uint8_t *header)
{
    const int c = target();
    // Leave the unused pages of the erased header sector untouched.
    const size_t pages = (LIST_HEADER_SIZE + FLASH_PAGE_SIZE - 1u) / FLASH_PAGE_SIZE;
    op(s_offset[c], header, pages * FLASH_PAGE_SIZE);
    // This header, and every data sector as written: a flash that took
    // nothing would still hold the older valid copy here. If any is wrong
    // the old copy stays in use, now and after a restart, and the next
    // update rewrites it.
    if (memcmp(copy(c), header, LIST_HEADER_SIZE) != 0 ||
        !list_copy_valid(copy(c))) {
        return false;
    }
    use(c);
    return true;
}
