// Differential fuzzer: structured CNAME chains vs. a simple reference model.
#include <assert.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dns_protocol.h"

#define POOL 8
static const char *pool[POOL] = {"n0.ex","n1.ex","alias.n1.ex","n3.ex","cdn.n3.ex","n5.ex","n6.ex","x.n6.ex"};
typedef struct { unsigned count; unsigned seq[16]; unsigned blocked_mask; } st_t;

static bool vis(const char *t, void *ctx) {
    st_t *s = ctx;
    int idx = -1;
    for (int i = 0; i < POOL; ++i) if (strcmp(t, pool[i]) == 0) idx = i;
    assert(idx >= 0);
    assert(s->count < 16);
    s->seq[s->count++] = (unsigned)idx;
    return !(s->blocked_mask & (1u << idx));
}

static size_t name_off[POOL]; // first wire offset of each pool name (for compression)
static size_t put_name(uint8_t *p, size_t pos, unsigned idx, bool compress, uint8_t casebits) {
    if (compress && name_off[idx]) { p[pos++] = 0xc0 | (uint8_t)(name_off[idx] >> 8); p[pos++] = (uint8_t)name_off[idx]; return pos; }
    if (!name_off[idx]) name_off[idx] = pos;
    const char *l = pool[idx]; unsigned k = 0;
    while (*l) {
        const char *d = strchr(l, '.'); size_t n = d ? (size_t)(d - l) : strlen(l);
        p[pos++] = (uint8_t)n;
        for (size_t i = 0; i < n; ++i, ++k) p[pos++] = (casebits >> (k & 7)) & 1 ? (uint8_t)toupper(l[i]) : (uint8_t)l[i];
        if (!d) break; l = d + 1;
    }
    p[pos++] = 0; return pos;
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    if (n < 3) return 0;
    uint8_t p[4096]; memset(p, 0, sizeof p); memset(name_off, 0, sizeof name_off);
    const bool qcname = d[0] & 1; const unsigned blocked = d[1]; const bool comp = d[0] & 2;
    p[2] = 0x81; p[3] = 0x80; p[5] = 1;
    size_t pos = put_name(p, 12, 0, false, d[2]);
    p[pos++] = 0; p[pos++] = qcname ? 5 : 1; p[pos++] = 0; p[pos++] = 1;
    const size_t qend = pos;
    unsigned nrr = 0; unsigned rtype[64], rcls[64], rown[64], rtgt[64];
    for (size_t i = 3; i + 1 < n && nrr < 64; i += 2) {
        uint8_t a = d[i], b = d[i + 1];
        rtype[nrr] = (a & 3) == 0 ? 1 : 5; rcls[nrr] = (a & 4) ? 3 : 1;
        rown[nrr] = (a >> 3) & 7; rtgt[nrr] = b & 7;
        pos = put_name(p, pos, rown[nrr], comp && (b & 8), b);
        p[pos++] = 0; p[pos++] = (uint8_t)rtype[nrr]; p[pos++] = 0; p[pos++] = (uint8_t)rcls[nrr];
        pos += 4; size_t rl = pos; pos += 2; size_t st = pos;
        if (rtype[nrr] == 5) pos = put_name(p, pos, rtgt[nrr], comp && (b & 16), b >> 3);
        else { memset(p + pos, 1, 4); pos += 4; }
        p[rl] = (uint8_t)((pos - st) >> 8); p[rl + 1] = (uint8_t)(pos - st);
        ++nrr;
    }
    p[6] = (uint8_t)(nrr >> 8); p[7] = (uint8_t)nrr;
    // Reference model.
    st_t want = {0}; dns_response_scan_result_t wr = DNS_RESPONSE_SCAN_OK; unsigned cur = 0;
    for (unsigned hop = 0;; ++hop) {
        int nx = -1;
        for (unsigned r = 0; r < nrr; ++r) if (rtype[r] == 5 && rcls[r] == 1 && rown[r] == cur) { nx = (int)rtgt[r]; break; }
        if (nx < 0) break;
        if (hop == 10) { wr = DNS_RESPONSE_SCAN_MALFORMED; break; }
        want.seq[want.count++] = (unsigned)nx; cur = (unsigned)nx;
        if (blocked & (1u << nx)) { wr = DNS_RESPONSE_SCAN_STOPPED; break; }
    }
    st_t got = {.blocked_mask = blocked};
    dns_question_t qq; if (!dns_protocol_parse_question(p, pos, &qq) || qq.question_end != qend) abort();
    const dns_response_scan_result_t gr = dns_protocol_inspect_response(p, pos, &qq, vis, &got);
    if (gr != wr || got.count != want.count || memcmp(got.seq, want.seq, want.count * sizeof(unsigned))) {
        fprintf(stderr, "mismatch gr=%d wr=%d got=%u want=%u\n", gr, wr, got.count, want.count); abort();
    }
    return 0;
}
