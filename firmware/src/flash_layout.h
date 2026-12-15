// Fixed flash map of the Pico 2 W (4 MiB). Offsets are from the start of
// the flash; the CPU sees them at XIP_BASE + offset.
//
//   0x000000  firmware, up to 760 KiB (checked at build time)
//   0x0BE000  list copy A: a header sector and 416 data sectors
//   0x25F000  list copy B, the same, to the end of the flash
//
// A firmware update by UF2 only writes the blocks of the firmware, so the
// list survives it.
#pragma once

#include "list_format.h"

#define FLASH_TOTAL_SIZE 0x400000u
#define FLASH_COPY_B (FLASH_TOTAL_SIZE - LIST_COPY_SIZE)
#define FLASH_COPY_A (FLASH_COPY_B - LIST_COPY_SIZE)
#define FLASH_FIRMWARE_MAX FLASH_COPY_A

_Static_assert(FLASH_COPY_A == 0x0BE000u && FLASH_COPY_B == 0x25F000u,
               "the map above and CMakeLists.txt's size check agree");
