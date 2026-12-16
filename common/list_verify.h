// Checks a copy of the list (list_format.h). At boot and after an update,
// and in the tests.
#pragma once

#include <stdbool.h>
#include <stdint.h>

// The copy is complete and whole: magic, count limits and the header's own
// CRC, then every data sector against its row (count and CRC).
bool list_copy_valid(const uint8_t *copy);

// The copy to use: 0 for a, 1 for b, -1 if neither is valid. Of two, the
// higher sequence number.
int list_newer_copy(const uint8_t *a, const uint8_t *b);
