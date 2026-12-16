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
// The other copy's sectors (0 is its header) known to be erased and not
// written since. Unknown at boot, so all clear then.
#define CLEAN_WORDS ((LIST_SECTOR_COUNT + 32u) / 32u)
static uint32_t s_clean[CLEAN_WORDS];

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
    memset(s_clean, 0, sizeof s_clean); // the other copy: unknown now
    dns_engine_set_list(c >= 0 ? copy(c) : NULL);
}

void flash_store_init(void)
{
    use(list_newer_copy(copy(0), copy(1)));
    printf("list: copy %c, %lu domains\n",
           s_active < 0 ? '-' : 'A' + s_active,
           (unsigned long)flash_store_domains());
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

// Runs with interrupts off. flash_range_* run from RAM and turn XIP back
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
    // Only fails if core 1 runs, which it never does; a write that went
    // wrong shows in the CRCs.
    (void)flash_safe_execute(run_op, &args, UINT32_MAX);
}

bool flash_store_erase_next(void)
{
    for (unsigned i = 0; i <= LIST_SECTOR_COUNT; ++i) {
        const uint32_t bit = UINT32_C(1) << (i % 32u);
        if (!(s_clean[i / 32u] & bit)) {
            op(s_offset[target()] + i * LIST_SECTOR_SIZE, NULL, 0);
            s_clean[i / 32u] |= bit;
            return true;
        }
    }
    return false;
}

_Static_assert(LIST_BUILD_PAGE == FLASH_PAGE_SIZE, "the builder fills pages");

void flash_store_write(unsigned sector, size_t offset,
                       const uint8_t page[LIST_BUILD_PAGE])
{
    const unsigned i = 1u + sector;
    s_clean[i / 32u] &= ~(UINT32_C(1) << (i % 32u));
    op(s_offset[target()] + i * LIST_SECTOR_SIZE + (uint32_t)offset, page,
       LIST_BUILD_PAGE);
}

uint32_t flash_store_next_seq(void)
{
    return s_active < 0 ? 1u : list_rd32(copy(s_active) + 4) + 1u;
}

bool flash_store_commit(const uint8_t *header)
{
    const int c = target();
    // Written now, so a later attempt erases it again if this one fails.
    s_clean[0] &= ~UINT32_C(1);
    op(s_offset[c], header, LIST_SECTOR_SIZE);
    // Header and every data sector as written. If any is wrong the old copy
    // stays in use, now and after a restart (list_newer_copy skips this
    // one), and the next update rewrites it.
    if (!list_copy_valid(copy(c))) {
        return false;
    }
    use(c);
    return true;
}
