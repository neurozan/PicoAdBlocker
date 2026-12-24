// The list in the flash: two copies (flash_layout.h), one in use and one
// an update rebuilds. Only core 0 uses it; a write stops core 1, which runs
// from the same flash, and interrupts.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "list_build.h"

// Picks the newest valid copy (list_verify.h) and hands it to the DNS
// engine.
void flash_store_init(void);

// False until a valid copy exists (a new board, before its first update):
// then nothing is blocked.
bool flash_store_has_list(void);

// Of the copy in use, counted when asked (for the status page).
uint32_t flash_store_domains(void);
uint64_t flash_store_version(void); // 0 if no copy is in use

// An update rebuilds the copy not in use: erase_next() until it returns
// false (one sector per call, about 50 ms with everything stopped when it
// needs erasing; the header goes first, so the copy is incomplete from then
// on), write() the keys a page at a time (list_build.h), then commit() the
// header (sequence number flash_store_next_seq()), which makes the copy the
// one in use if it then reads back valid. A failure, or a power cut before commit(),
// leaves the old copy in use.
//
// erase_next() skips sectors already blank (all 0xFF): after an attempt
// that failed before any data came (no internet, say), the next erases
// nothing, however often it is retried, across restarts too.
bool flash_store_erase_next(void);
void flash_store_write(unsigned sector, size_t offset,
                       const uint8_t page[LIST_BUILD_PAGE]);
uint32_t flash_store_next_seq(void);
bool flash_store_commit(const uint8_t *header);
