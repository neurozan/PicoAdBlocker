// The list in the flash: two copies (flash_layout.h), one in use and one
// an update rebuilds. Everything runs on core 0; core 1 never runs, so a
// write only has to stop interrupts.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "list_build.h"

// Picks the newest complete copy, checks its sectors (CRC) and hands it to
// the DNS engine.
void flash_store_init(void);

// Of the copy in use, counted when asked (for the status page).
unsigned flash_store_valid_sectors(void);
uint32_t flash_store_domains(void);
uint64_t flash_store_version(void); // 0 if no copy is in use

// An update rebuilds the copy not in use: erase_next() until it returns
// false (one sector per call, about 50 ms with everything stopped; the
// header goes first, so the copy is incomplete from then on), write() the
// keys a page at a time (list_build.h), then commit() the header (sequence
// number flash_store_next_seq()), which makes the copy the one in use if
// every data sector matches it and it reads back. A failure or power cut before commit() leaves the old
// copy in use.
//
// erase_next() skips sectors erased and not written since: after an
// attempt that failed before any data came (no internet, say), the next
// erases nothing, however often it is retried.
bool flash_store_erase_next(void);
void flash_store_write(unsigned sector, size_t offset,
                       const uint8_t page[LIST_BUILD_PAGE]);
uint32_t flash_store_next_seq(void);
bool flash_store_commit(const uint8_t *header);
