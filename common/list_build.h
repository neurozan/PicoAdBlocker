// Builds a copy of the list (list_format.h) from a HaGeZi "Wildcard
// Domains" list, in one pass as it downloads.
//
// Each name goes to its data sector as it arrives. Each sector fills one
// flash page (256 bytes) in RAM, and a full page goes to `write` at once,
// after the sector's earlier pages; the last, partial pages go at the
// end, padded with 0xFF. So every page is written once, onto erased
// flash: the sectors of the new copy must be erased first, and the header,
// built at the end, goes in last.
//
// A name that finds its sector full (LIST_SECTOR_CAPACITY) is left out and
// counted; the PRO list fills the fullest sector to about 80%.
//
// Lines that are not a domain name are skipped: comments, blank lines,
// single labels and anything malformed. tests/reference.py builds the same
// bytes from the same rules.
//
// No I/O and no allocation, so it is tested on the PC.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "list_format.h"

#define LIST_BUILD_LINE_MAX 255u // longer lines are skipped
#define LIST_BUILD_PAGE 256u     // the flash's page

// Writes one page at `offset` (a multiple of LIST_BUILD_PAGE) into data
// sector `sector` of the new copy.
typedef void (*list_build_write_t)(unsigned sector, size_t offset,
                                   const uint8_t page[LIST_BUILD_PAGE]);

typedef struct {
    list_build_write_t write;
    uint32_t domains; // names read, repeats included
    uint64_t version; // "# Version: 2026.1214.1130", as 202612141130; 0 if none
    uint32_t dropped; // names whose sector was full
    uint16_t count[LIST_SECTOR_COUNT]; // keys per sector
    uint32_t crc[LIST_SECTOR_COUNT];   // of the sector's keys so far
    // Once list_build_end has flushed the pages, the firmware can reuse
    // their storage for the header. Both buffers are word-aligned.
    union {
        _Alignas(4) uint8_t page[LIST_SECTOR_COUNT][LIST_BUILD_PAGE];
        _Alignas(4) uint8_t header[LIST_SECTOR_SIZE];
    };
    size_t line_len; // the line being read; > LIST_BUILD_LINE_MAX if too long
    char line[LIST_BUILD_LINE_MAX];
} list_build_t;

void list_build_begin(list_build_t *b, list_build_write_t write);

// Takes the next bytes of the list.
void list_build_feed(list_build_t *b, const uint8_t *data, size_t len);

// After the last byte: writes the pages still being filled.
void list_build_end(list_build_t *b);

// The header of the new copy, with sequence number `seq`.
void list_build_header(const list_build_t *b, uint32_t seq,
                       uint8_t out[LIST_SECTOR_SIZE]);
