// Membership test against a list image read in place (on the device, the
// list area of the flash through XIP). Needs no RAM and no index.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// True if the image holds this hash. A sector whose header is not valid
// (erased, or cleared after a failed CRC) holds nothing.
bool list_contains_hash(const uint8_t *image, uint64_t hash);

// True if the name or any parent with at least one dot is in the list.
// The name must already be normalized: lowercase, no trailing dot. Names
// without a dot are never blocked by the list.
bool list_contains_domain_or_parent(const uint8_t *image,
                                    const char *name, size_t len);
