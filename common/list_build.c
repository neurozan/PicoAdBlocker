#include "list_build.h"

#include <string.h>

#include "crc32.h"
#include "hash64.h"

void list_build_begin(list_build_t *b, list_build_write_t write)
{
    memset(b, 0, sizeof *b);
    b->write = write;
}

static void add_name(list_build_t *b, const char *name, size_t len)
{
    ++b->domains;
    const uint64_t hash = hash64_name(name, len);
    const unsigned s = list_sector_of(hash);
    if (b->count[s] == LIST_SECTOR_CAPACITY) {
        ++b->dropped;
        return;
    }
    uint8_t entry[LIST_ENTRY_SIZE];
    const uint64_t key = list_key_of(hash);
    for (unsigned i = 0; i < LIST_ENTRY_SIZE; ++i) {
        entry[i] = (uint8_t)(key >> (8u * i));
    }
    b->crc[s] = crc32_update(b->crc[s], entry, LIST_ENTRY_SIZE);
    // The key's bytes, at the end of the sector's keys; a key may straddle
    // two pages.
    const size_t at = (size_t)b->count[s]++ * LIST_ENTRY_SIZE;
    for (size_t i = 0; i < LIST_ENTRY_SIZE; ++i) {
        const size_t pos = (at + i) % LIST_BUILD_PAGE;
        b->page[s][pos] = entry[i];
        if (pos == LIST_BUILD_PAGE - 1u) {
            b->write(s, at + i - pos, b->page[s]);
        }
    }
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
           c == '\v';
}

// "# Version: 2026.1214.1130.07" gives 202612141130. `p` is after the '#'.
static bool parse_version(const char *p, const char *end, uint64_t *out)
{
    while (p < end && is_space(*p)) {
        ++p;
    }
    if (end - p < 8 || memcmp(p, "Version:", 8) != 0) {
        return false;
    }
    p += 8;
    while (p < end && is_space(*p)) {
        ++p;
    }
    uint64_t v = 0;
    for (int group = 0; group < 3; ++group) {
        if (group > 0 && (p == end || *p++ != '.')) {
            return false;
        }
        for (int i = 0; i < 4; ++i, ++p) {
            if (p == end || *p < '0' || *p > '9') {
                return false;
            }
            v = v * 10u + (uint64_t)(*p - '0');
        }
    }
    *out = v;
    return true;
}

// A domain of two labels or more, each 1 to 63 of a-z 0-9 - _, at most
// 253 bytes, with an optional trailing dot; uppercase is lowered. Anything
// else is skipped.
static void take_name(list_build_t *b, char *p, size_t len)
{
    if (len > 0 && p[len - 1] == '.') {
        --len;
    }
    if (len == 0 || len > 253) {
        return;
    }
    // Normalize the completed line in place. It is discarded after parsing.
    size_t label = 0;
    bool dotted = false;
    for (size_t i = 0; i < len; ++i) {
        char c = p[i];
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c - 'A' + 'a');
            p[i] = c;
        }
        if (c == '.') {
            if (label == 0) {
                return;
            }
            label = 0;
            dotted = true;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                   c == '-' || c == '_') {
            if (++label > 63) {
                return;
            }
        } else {
            return;
        }
    }
    if (label > 0 && dotted) {
        add_name(b, p, len);
    }
}

static void take_line(list_build_t *b)
{
    char *p = b->line;
    const char *end = b->line + b->line_len;
    while (p < end && is_space(*p)) {
        ++p;
    }
    while (end > p && is_space(end[-1])) {
        --end;
    }
    if (p == end) {
        return;
    }
    if (*p == '#') {
        uint64_t v;
        if (b->version == 0 && parse_version(p + 1, end, &v)) {
            b->version = v;
        }
        return;
    }
    take_name(b, p, (size_t)(end - p));
}

void list_build_feed(list_build_t *b, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        const char c = (char)data[i];
        if (c == '\n') {
            if (b->line_len <= LIST_BUILD_LINE_MAX) {
                take_line(b);
            }
            b->line_len = 0;
        } else if (b->line_len < LIST_BUILD_LINE_MAX) {
            b->line[b->line_len++] = c;
        } else {
            b->line_len = LIST_BUILD_LINE_MAX + 1u; // too long: skipped
        }
    }
}

void list_build_end(list_build_t *b)
{
    if (b->line_len > 0 && b->line_len <= LIST_BUILD_LINE_MAX) {
        take_line(b); // the last line had no newline
    }
    b->line_len = 0;
    for (unsigned s = 0; s < LIST_SECTOR_COUNT; ++s) {
        const size_t used = (size_t)b->count[s] * LIST_ENTRY_SIZE;
        const size_t tail = used % LIST_BUILD_PAGE;
        if (tail != 0) {
            // Full pages overwrite every byte. Only the last needs padding.
            memset(b->page[s] + tail, 0xff, LIST_BUILD_PAGE - tail);
            b->write(s, used - tail, b->page[s]);
        }
    }
}

static void put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; ++i) {
        p[i] = (uint8_t)(v >> (8u * i));
    }
}

void list_build_header(const list_build_t *b, uint32_t seq,
                       uint8_t out[LIST_SECTOR_SIZE])
{
    memset(out, 0xff, LIST_SECTOR_SIZE);
    memcpy(out, "HZL2", 4);
    put32(out + 4, seq);
    put32(out + 8, (uint32_t)b->version);
    put32(out + 12, (uint32_t)(b->version >> 32));
    for (unsigned s = 0; s < LIST_SECTOR_COUNT; ++s) {
        uint8_t *row = out + LIST_HEADER_TABLE + LIST_HEADER_ROW * s;
        row[0] = (uint8_t)b->count[s];
        row[1] = (uint8_t)(b->count[s] >> 8);
        put32(row + 2, b->crc[s]);
    }
    put32(out + LIST_HEADER_CRC, crc32_update(0, out, LIST_HEADER_CRC));
}
