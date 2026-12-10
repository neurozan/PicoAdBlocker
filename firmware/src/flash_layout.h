// Fixed flash map of the Pico 2 W (4 MiB). Offsets are from the start of
// the flash; the CPU sees them at XIP_BASE + offset.
//
//   0x000000  firmware, up to 2 MiB (checked at build time)
//   0x200000  block list, 512 sectors of 4 KiB (common/list_format.h)
//
// A firmware update by UF2 only writes the blocks of the firmware, so the
// list survives it.
#pragma once

#include "list_format.h"

#define FLASH_FIRMWARE_MAX 0x200000u
#define FLASH_LIST_OFFSET 0x200000u
#define FLASH_TOTAL_SIZE 0x400000u

_Static_assert(FLASH_FIRMWARE_MAX <= FLASH_LIST_OFFSET,
               "the firmware ends where the list begins");
_Static_assert(FLASH_LIST_OFFSET + LIST_IMAGE_SIZE == FLASH_TOTAL_SIZE,
               "the list fills the rest of the flash");
