// Membership test against a copy of the list read in place (on the device,
// through XIP). Needs no RAM and no index.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// valid: one bit per sector (bit i of word i / 32), set only for sectors
// that passed list_sector_valid; a cleared bit makes the sector hold
// nothing.
#define LIST_VALID_WORDS 13u // LIST_SECTOR_COUNT / 32

// True if the copy holds this hash.
bool list_contains_hash(const uint8_t *copy, const uint32_t *valid,
                        uint64_t hash);

// True if the name or any parent with at least one dot is in the list.
// The name must already be normalized: lowercase, no trailing dot. Names
// without a dot are never blocked by the list.
bool list_contains_domain_or_parent(const uint8_t *copy,
                                    const uint32_t *valid,
                                    const char *name, size_t len);
