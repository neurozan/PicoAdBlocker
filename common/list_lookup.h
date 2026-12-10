// Membership test against a list image read in place (on the device, the
// list area of the flash through XIP). Needs no RAM and no index.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// valid: one bit per sector (bit i of word i / 32), set for sectors that
// passed their CRC; a cleared bit makes the sector hold nothing. NULL
// trusts every sector whose header looks right (the host tools).
#define LIST_VALID_WORDS 16u // LIST_SECTOR_COUNT / 32

// True if the image holds this hash. A sector whose header is not valid
// (erased, for example) holds nothing.
bool list_contains_hash(const uint8_t *image, const uint32_t *valid,
                        uint64_t hash);

// True if the name or any parent with at least one dot is in the list.
// The name must already be normalized: lowercase, no trailing dot. Names
// without a dot are never blocked by the list.
bool list_contains_domain_or_parent(const uint8_t *image,
                                    const uint32_t *valid,
                                    const char *name, size_t len);
