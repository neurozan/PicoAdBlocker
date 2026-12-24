// libFuzzer target: the DNS engine as the transports use it, on arbitrary
// queries and replies. A query is planned; a local answer is written over
// it, or it is "forwarded" and arbitrary bytes come back as the router's
// reply. Buffers are exactly the capacity passed, so ASan stops any write
// or read past it.
//
// Random bytes almost never hash to a listed name or match a Question, so
// flags can splice them in: a listed name as the query's Question, the
// query's Question at the head of the reply, and a CNAME to a listed name
// as its first record.
//
// Input: flags, two capacity margins, the query's length (2 bytes), the
// query, then the reply.
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "dns_engine.h"
#include "list_build.h"
#include "list_format.h"
#include "list_verify.h"

enum {
    F_TCP = 1,        // planned as over TCP (no EDNS clamp)
    F_NO_LIST = 2,    // a new board: no list
    F_PAUSED = 4,     // filtering paused
    F_AROUND = 8,     // the reply carries the query's Question
    F_TRUNCATED = 16, // the reply was larger than the buffer
    F_LISTED = 32,    // the query asks for a listed name
    F_CNAME = 64,     // with F_AROUND: a CNAME to a listed name first
};

// Listed names in wire form; sizeof counts the final zero.
static const uint8_t ADS[] = "\3ads\7example\3com";
static const uint8_t XYZ[] = "\1x\1y\1z";

#define NOW_S 100u
#define UPSTREAM_ID 0xBEEFu

static uint8_t *s_copy;

static void write_page(unsigned sector, size_t offset,
                       const uint8_t page[LIST_BUILD_PAGE])
{
    memcpy(s_copy + (size_t)(1u + sector) * LIST_SECTOR_SIZE + offset, page,
           LIST_BUILD_PAGE);
}

// Short names a fuzzer can reach, and the usual kinds.
static void make_list(void)
{
    static list_build_t b;
    static const char text[] = "a.b\nads.example.com\ntrack.er\nx.y.z\n";
    s_copy = malloc(LIST_COPY_SIZE);
    assert(s_copy);
    memset(s_copy, 0xff, LIST_COPY_SIZE);
    list_build_begin(&b, write_page);
    list_build_feed(&b, (const uint8_t *)text, sizeof text - 1);
    list_build_end(&b);
    list_build_header(&b, 1, s_copy);
    assert(list_copy_valid(s_copy));
}

static uint8_t *dup(const uint8_t *data, size_t len, size_t cap)
{
    uint8_t *p = malloc(cap ? cap : 1);
    assert(p);
    memcpy(p, data, len);
    return p;
}

static void reply(const dns_forwarded_t *fwd, const uint8_t *data,
                  size_t size, unsigned flags, size_t margin)
{
    // The reply as it would arrive.
    size_t len = size;
    uint8_t *raw;
    if ((flags & F_AROUND) && size >= DNS_PROTOCOL_HEADER_SIZE) {
        static const uint8_t rr[] = {0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60,
                                     0,    sizeof XYZ};
        const size_t extra = (flags & F_CNAME) ? sizeof rr + sizeof XYZ : 0;
        len = size + fwd->question_len + extra;
        raw = malloc(len);
        assert(raw);
        uint8_t *w = raw;
        memcpy(w, data, DNS_PROTOCOL_HEADER_SIZE);
        dns_protocol_write_u16(w, UPSTREAM_ID);
        dns_protocol_write_u16(w + 2, (uint16_t)(dns_protocol_read_u16(w + 2) |
                                                 DNS_PROTOCOL_FLAG_QR));
        dns_protocol_write_u16(w + 4, 1); // one Question
        w += DNS_PROTOCOL_HEADER_SIZE;
        memcpy(w, fwd->question, fwd->question_len);
        w += fwd->question_len;
        if (extra) {
            memcpy(w, rr, sizeof rr);
            memcpy(w + sizeof rr, XYZ, sizeof XYZ);
            w += extra;
        }
        memcpy(w, data + DNS_PROTOCOL_HEADER_SIZE,
               size - DNS_PROTOCOL_HEADER_SIZE);
    } else {
        raw = dup(data, size, size);
    }

    const size_t cap = len + margin;
    uint8_t *pkt = dup(raw, len, cap);
    size_t out = 0;
    const dns_reply_t r = dns_engine_reply(pkt, cap, len, fwd,
                                           (flags & F_TRUNCATED) != 0, NOW_S,
                                           &out);
    if (r == DNS_REPLY_PASS || r == DNS_REPLY_BLOCKED) {
        assert(out >= DNS_PROTOCOL_HEADER_SIZE && out <= cap);
        assert(dns_protocol_read_u16(pkt) == fwd->original_id);
    }
    free(pkt);
    free(raw);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!s_copy) {
        make_list();
    }
    if (size < 5 || size > 70000) {
        return 0;
    }
    const unsigned flags = data[0];
    const size_t local_margin = data[1];
    const size_t reply_margin = data[2];
    size_t qlen = (size_t)data[3] << 8 | data[4];
    data += 5;
    size -= 5;
    if (qlen > size) {
        qlen = size;
    }

    dns_engine_reset();
    dns_engine_set_list((flags & F_NO_LIST) ? NULL : s_copy);
    if (flags & F_PAUSED) {
        dns_engine_pause(60, NOW_S);
    }

    // The query, with a listed name spliced in after its header.
    size_t len = qlen;
    uint8_t *query;
    if ((flags & F_LISTED) && qlen >= DNS_PROTOCOL_HEADER_SIZE) {
        len = qlen + sizeof ADS;
        query = malloc(len);
        assert(query);
        memcpy(query, data, DNS_PROTOCOL_HEADER_SIZE);
        memcpy(query + DNS_PROTOCOL_HEADER_SIZE, ADS, sizeof ADS);
        memcpy(query + DNS_PROTOCOL_HEADER_SIZE + sizeof ADS,
               data + DNS_PROTOCOL_HEADER_SIZE, qlen - DNS_PROTOCOL_HEADER_SIZE);
    } else {
        query = dup(data, qlen, qlen);
    }

    const size_t cap = len + local_margin;
    uint8_t *q = dup(query, len, cap);
    dns_plan_t plan;
    const dns_action_t a =
        dns_engine_plan(q, len, (flags & F_TCP) != 0, NOW_S, &plan);
    if (a == DNS_LOCAL) {
        const size_t n = dns_engine_local_reply(q, cap, len, &plan);
        if (n) {
            assert(n >= DNS_PROTOCOL_HEADER_SIZE && n <= cap);
            assert(dns_protocol_read_u16(q) == dns_protocol_read_u16(data));
        }
    } else if (a == DNS_FORWARD) {
        const dns_forwarded_t fwd = dns_engine_forwarded(&plan, q, UPSTREAM_ID);
        assert(fwd.question_len <= DNS_QUESTION_MAX);
        assert(fwd.original_id == dns_protocol_read_u16(data));

        uint8_t *sf = malloc(DNS_SERVFAIL_MAX);
        assert(sf);
        const size_t n = dns_engine_servfail(sf, DNS_SERVFAIL_MAX, &fwd);
        assert(n >= DNS_PROTOCOL_HEADER_SIZE && n <= DNS_SERVFAIL_MAX);
        assert(dns_protocol_read_u16(sf) == fwd.original_id);
        free(sf);

        // Written again for DNS over TLS, it is the same question.
        uint8_t *again = malloc(DNS_QUERY_MAX);
        assert(again);
        const size_t m = dns_engine_query(again, &fwd);
        assert(m <= DNS_QUERY_MAX);
        dns_question_t question;
        dns_edns_t edns;
        assert(dns_protocol_parse_question(again, m, &question));
        assert(dns_protocol_question_fingerprint(&question) ==
               fwd.fingerprint);
        assert(dns_protocol_parse_edns_request(again, m, question.question_end,
                                               &edns) == plan.edns.state);
        assert(edns.dnssec_ok == plan.edns.dnssec_ok);
        free(again);

        reply(&fwd, data + qlen, size - qlen, flags, reply_margin);
    }
    free(q);
    free(query);

    // What the status page reads.
    size_t i = 0;
    for (const dns_blocked_t *e = dns_engine_recent(0); e;
         e = dns_engine_recent(++i)) {
        assert(i < DNS_RECENT_COUNT);
        assert(strlen(e->domain) <= DNS_PROTOCOL_MAX_NAME_TEXT);
        assert(strlen(e->cname) <= DNS_PROTOCOL_MAX_NAME_TEXT);
    }
    return 0;
}
