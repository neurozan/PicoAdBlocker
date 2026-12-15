// Runs the board's list code on the PC, for the tests.
//
//   list_check build CHUNK SEQ < list.txt > COPY.img
//       Builds a copy as an update does, the list fed in pieces of CHUNK
//       bytes, into an erased (0xFF) copy. A write to a page already
//       written stops it: the board writes each page once.
//
//   list_check query COPY.img < names
//       Prints 1 (blocked) or 0 for each name on stdin, one per line.
//
//   list_check pick A.img B.img
//       Prints the copy the board would use: 0, 1 or -1.
//
//   list_check hash < names
//       Prints the list hash of each name, to compare with reference.py.
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hash64.h"
#include "list_format.h"
#include "list_lookup.h"
#include "list_build.h"
#include "list_verify.h"

static uint8_t *read_stream(FILE *f, size_t *len)
{
    size_t cap = 1u << 16, used = 0;
    uint8_t *buf = malloc(cap);
    for (;;) {
        if (used == cap) {
            cap *= 2;
            buf = realloc(buf, cap);
        }
        const size_t n = fread(buf + used, 1, cap - used, f);
        if (n == 0) {
            break;
        }
        used += n;
    }
    *len = used;
    return buf;
}

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return NULL;
    }
    uint8_t *buf = read_stream(f, len);
    fclose(f);
    return buf;
}

static uint8_t *s_copy; // being built

static void write_flash(unsigned sector, size_t offset,
                        const uint8_t page[LIST_BUILD_PAGE])
{
    uint8_t *at = s_copy + (size_t)(1u + sector) * LIST_SECTOR_SIZE + offset;
    if (sector >= LIST_SECTOR_COUNT || offset % LIST_BUILD_PAGE != 0 ||
        offset + LIST_BUILD_PAGE > LIST_SECTOR_SIZE) {
        fprintf(stderr, "bad write: sector %u offset %zu\n", sector, offset);
        exit(1);
    }
    for (size_t i = 0; i < LIST_BUILD_PAGE; ++i) {
        if (at[i] != 0xFF) {
            fprintf(stderr, "page written twice in sector %u\n", sector);
            exit(1);
        }
    }
    memcpy(at, page, LIST_BUILD_PAGE);
}

// Builds a copy as an update does. Writes it to stdout and a summary to
// stderr.
static int build(size_t chunk, uint32_t seq)
{
    size_t len = 0;
    uint8_t *text = read_stream(stdin, &len);
    static list_build_t b;
    s_copy = malloc(LIST_COPY_SIZE);
    if (!text || !s_copy || chunk == 0) {
        return 1;
    }
    memset(s_copy, 0xFF, LIST_COPY_SIZE); // erased
    list_build_begin(&b, write_flash);
    for (size_t at = 0; at < len; at += chunk) {
        list_build_feed(&b, text + at, len - at < chunk ? len - at : chunk);
    }
    list_build_end(&b);
    list_build_header(&b, seq, s_copy);
    fwrite(s_copy, 1, LIST_COPY_SIZE, stdout);
    fprintf(stderr, "domains=%u version=%llu dropped=%u\n",
            (unsigned)b.domains, (unsigned long long)b.version,
            (unsigned)b.dropped);
    free(text);
    free(s_copy);
    return 0;
}

// Reads one line from stdin as a name: without surrounding spaces or a
// trailing dot, lowercased, as the DNS engine hands names to the lookup.
// A line longer than the buffer is cut, so every line still gives exactly
// one answer.
static bool next_name(char *name, size_t cap, size_t *len_out)
{
    size_t len = 0;
    int c;
    while ((c = getchar()) != EOF && c != '\n') {
        if (len == 0 && isspace(c)) {
            continue;
        }
        if (len < cap) {
            name[len++] = (char)tolower(c);
        }
    }
    if (c == EOF && len == 0) {
        return false;
    }
    while (len > 0 && isspace((unsigned char)name[len - 1])) {
        --len;
    }
    if (len > 0 && name[len - 1] == '.') {
        --len;
    }
    *len_out = len;
    return true;
}

static uint8_t *read_copy(const char *path)
{
    size_t len = 0;
    uint8_t *copy = read_file(path, &len);
    if (copy && len != LIST_COPY_SIZE) {
        fprintf(stderr, "%s: wrong size\n", path);
        exit(1);
    }
    return copy;
}

// As the board does: an incomplete copy blocks nothing, and a sector that
// fails its CRC holds nothing.
static int query(const char *path)
{
    uint8_t *copy = read_copy(path);
    if (!copy) {
        return 1;
    }
    uint32_t valid[LIST_VALID_WORDS] = {0};
    for (unsigned i = 0; list_header_valid(copy) && i < LIST_SECTOR_COUNT;
         ++i) {
        if (list_sector_valid(copy, i)) {
            valid[i / 32u] |= UINT32_C(1) << (i % 32u);
        }
    }
    char line[1024];
    size_t len;
    while (next_name(line, sizeof line, &len)) {
        const bool blocked =
            len <= 253 && list_contains_domain_or_parent(copy, valid, line, len);
        putchar(blocked ? '1' : '0');
        putchar('\n');
    }
    free(copy);
    return 0;
}

static int pick(const char *a_path, const char *b_path)
{
    uint8_t *a = read_copy(a_path), *b = read_copy(b_path);
    if (!a || !b) {
        return 1;
    }
    printf("%d\n", list_newer_copy(a, b));
    free(a);
    free(b);
    return 0;
}

static int hash(void)
{
    char line[1024];
    size_t len;
    while (next_name(line, sizeof line, &len)) {
        printf("%016llx\n", (unsigned long long)hash64_name(line, len));
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "build") == 0) {
        return build(strtoul(argv[2], NULL, 10),
                     (uint32_t)strtoul(argv[3], NULL, 10));
    }
    if (argc == 3 && strcmp(argv[1], "query") == 0) {
        return query(argv[2]);
    }
    if (argc == 4 && strcmp(argv[1], "pick") == 0) {
        return pick(argv[2], argv[3]);
    }
    if (argc == 2 && strcmp(argv[1], "hash") == 0) {
        return hash();
    }
    fprintf(stderr, "usage: %s build CHUNK SEQ < list.txt > COPY.img\n"
                    "       %s query COPY.img < names\n"
                    "       %s pick A.img B.img\n"
                    "       %s hash < names\n",
            argv[0], argv[0], argv[0], argv[0]);
    return 2;
}
