// Host tool built from the same C code as the firmware.
//
//   list_check verify LIST.img LIST.man
//       Checks the manifest and every sector, as the device does before
//       writing them. Prints a one-line summary; exits 1 on any failure.
//
//   list_check query LIST.img < names
//       Prints 1 (blocked) or 0 for each name on stdin, one per line.
//
//   list_check hash < names
//       Prints the list hash of each name, to compare with the generator.
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hash64.h"
#include "list_format.h"
#include "list_lookup.h"
#include "list_verify.h"
#include "sha256.h"

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return NULL;
    }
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
    fclose(f);
    *len = used;
    return buf;
}

static int verify(const char *img_path, const char *man_path)
{
    size_t img_len = 0, man_len = 0;
    uint8_t *img = read_file(img_path, &img_len);
    uint8_t *man = read_file(man_path, &man_len);
    if (!img || !man) {
        return 1;
    }

    list_manifest_t info;
    if (!list_manifest_parse(man, man_len, &info)) {
        fprintf(stderr, "%s: not a valid manifest\n", man_path);
        return 1;
    }
    if (img_len != LIST_IMAGE_SIZE) {
        fprintf(stderr, "%s: %zu bytes, expected %u\n", img_path, img_len,
                LIST_IMAGE_SIZE);
        return 1;
    }

    unsigned long total = 0;
    unsigned fullest = 0;
    for (unsigned i = 0; i < LIST_SECTOR_COUNT; ++i) {
        const uint8_t *sector = img + (size_t)i * LIST_SECTOR_SIZE;
        uint8_t sha[32];
        sha256(sector, LIST_SECTOR_SIZE, sha);
        if (memcmp(sha, list_manifest_sector_sha(man, i), 32) != 0) {
            fprintf(stderr, "sector %u: SHA-256 differs from manifest\n", i);
            return 1;
        }
        if (!list_sector_valid(sector, i)) {
            fprintf(stderr, "sector %u: invalid structure\n", i);
            return 1;
        }
        const unsigned count = list_sector_count(sector);
        total += count;
        if (count > fullest) {
            fullest = count;
        }
    }
    if (total != info.count) {
        fprintf(stderr, "sectors hold %lu domains, manifest says %u\n",
                total, (unsigned)info.count);
        return 1;
    }

    printf("ok list_id=%u count=%u version=%llu fullest_sector=%u/%u\n",
           (unsigned)info.list_id, (unsigned)info.count,
           (unsigned long long)info.source_version, fullest,
           LIST_SECTOR_CAPACITY);
    free(img);
    free(man);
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

static int query(const char *img_path)
{
    size_t img_len = 0;
    uint8_t *img = read_file(img_path, &img_len);
    if (!img) {
        return 1;
    }
    if (img_len != LIST_IMAGE_SIZE) {
        fprintf(stderr, "%s: wrong size\n", img_path);
        return 1;
    }

    char line[1024];
    size_t len;
    while (next_name(line, sizeof line, &len)) {
        const bool blocked = len <= 253 &&
                             list_contains_domain_or_parent(img, NULL, line, len);
        putchar(blocked ? '1' : '0');
        putchar('\n');
    }
    free(img);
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
    if (argc == 4 && strcmp(argv[1], "verify") == 0) {
        return verify(argv[2], argv[3]);
    }
    if (argc == 3 && strcmp(argv[1], "query") == 0) {
        return query(argv[2]);
    }
    if (argc == 2 && strcmp(argv[1], "hash") == 0) {
        return hash();
    }
    fprintf(stderr, "usage: %s verify LIST.img LIST.man\n"
                    "       %s query LIST.img < names\n"
                    "       %s hash < names\n", argv[0], argv[0], argv[0]);
    return 2;
}
