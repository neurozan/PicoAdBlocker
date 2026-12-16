// Membership test against a valid copy of the list (list_verify.h) read in
// place (on the device, through XIP). Needs no RAM and no index.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// True if the copy holds this hash.
bool list_contains_hash(const uint8_t *copy, uint64_t hash);

// True if the name or any parent with at least one dot is in the list.
// The name must already be normalized: lowercase, no trailing dot. Names
// without a dot are never blocked by the list.
bool list_contains_domain_or_parent(const uint8_t *copy, const char *name,
                                    size_t len);
