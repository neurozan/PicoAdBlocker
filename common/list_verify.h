// Checks a copy of the list (list_format.h): its header, which copy is in
// use, and each data sector. At boot and after an update, and in the tests.
#pragma once

#include <stdbool.h>
#include <stdint.h>

// Magic, count limits and the header's own CRC: the copy is complete.
bool list_header_valid(const uint8_t *copy);

// The copy to use: 0 for a, 1 for b, -1 if neither is complete. Of two,
// the higher sequence number.
int list_newer_copy(const uint8_t *a, const uint8_t *b);

// Data sector `index` of a complete copy holds the keys its header row
// describes (count and CRC). A sector that fails is left out of lookups.
bool list_sector_valid(const uint8_t *copy, unsigned index);
