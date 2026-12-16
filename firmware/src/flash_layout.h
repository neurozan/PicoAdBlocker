// Fixed flash map of the Pico 2 W (4 MiB). Offsets are from the start of
// the flash; the CPU sees them at XIP_BASE + offset.
//
//   0x000000  firmware, up to 756 KiB (checked at build time)
//   0x0BD000  list copy A: a header sector and 416 data sectors
//   0x25E000  list copy B, the same
//   0x3FF000  the last sector, left alone
//
// A firmware update by UF2 writes the blocks of the firmware and erases the
// last sector: the SDK's UF2s carry a block there for the RP2350-E10
// erratum, as the SDK's own flash users (btstack) know. The list survives.
#pragma once

#include "list_format.h"

#define FLASH_TOTAL_SIZE 0x400000u
#define FLASH_LIST_END (FLASH_TOTAL_SIZE - LIST_SECTOR_SIZE)
#define FLASH_COPY_B (FLASH_LIST_END - LIST_COPY_SIZE)
#define FLASH_COPY_A (FLASH_COPY_B - LIST_COPY_SIZE)
#define FLASH_FIRMWARE_MAX FLASH_COPY_A

_Static_assert(FLASH_COPY_A == 0x0BD000u && FLASH_COPY_B == 0x25E000u,
               "the map above and CMakeLists.txt's size check agree");
