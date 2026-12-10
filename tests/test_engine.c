// Tests for the DNS decisions (dns_engine.c, rules.c) on the PC, against a
// real list image. tests/test_firmware.py builds the image and runs:
//
//   test_engine LIST.img
//
// The list holds ads.example.com, tracker.test and 1000 fillers.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_engine.h"
#include "hash64.h"
#include "list_format.h"
#include "list_lookup.h"
#include "rules.h"

static uint8_t *s_image;

static size_t wire_name(uint8_t *p, size_t pos, const char *name)
{
    while (*name) {
        const char *dot = strchr(name, '.');
        const size_t n = dot ? (size_t)(dot - name) : strlen(name);
        p[pos++] = (uint8_t)n;
        memcpy(p + pos, name, n);
        pos += n;
        name += n + (dot ? 1 : 0);
    }
    p[pos++] = 0;
    return pos;
}

static size_t query(uint8_t *p, const char *name, uint16_t qtype)
{
    memset(p, 0, 512);
    dns_protocol_write_u16(p, 0x1234);
    dns_protocol_write_u16(p + 2, DNS_PROTOCOL_FLAG_RD);
    dns_protocol_write_u16(p + 4, 1);
    size_t pos = wire_name(p, DNS_PROTOCOL_HEADER_SIZE, name);
    dns_protocol_write_u16(p + pos, qtype);
    dns_protocol_write_u16(p + pos + 2, DNS_PROTOCOL_CLASS_IN);
    return pos + 4;
}

// The router's reply to a forwarded query: optionally a CNAME to `target`,
// then an A record.
static size_t reply(uint8_t *p, size_t qlen, uint16_t id, const char *target)
{
    dns_protocol_write_u16(p, id);
    dns_protocol_write_u16(p + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RD |
                                      DNS_PROTOCOL_FLAG_RA);
    size_t pos = qlen;
    uint16_t answers = 0;
    if (target) {
        p[pos++] = 0xc0;
        p[pos++] = DNS_PROTOCOL_HEADER_SIZE;
        dns_protocol_write_u16(p + pos, DNS_PROTOCOL_TYPE_CNAME);
        dns_protocol_write_u16(p + pos + 2, DNS_PROTOCOL_CLASS_IN);
        memset(p + pos + 4, 0, 4);
        const size_t rdlen_at = pos + 8;
        pos = wire_name(p, pos + 10, target);
        dns_protocol_write_u16(p + rdlen_at, (uint16_t)(pos - rdlen_at - 2));
        ++answers;
    }
    // The A record's owner: the CNAME target, or the question.
    if (target) {
        pos = wire_name(p, pos, target);
    } else {
        p[pos++] = 0xc0;
        p[pos++] = DNS_PROTOCOL_HEADER_SIZE;
    }
    dns_protocol_write_u16(p + pos, 1);
    dns_protocol_write_u16(p + pos + 2, DNS_PROTOCOL_CLASS_IN);
    memset(p + pos + 4, 0, 4);
    dns_protocol_write_u16(p + pos + 8, 4);
    memcpy(p + pos + 10, "\xc0\x00\x02\x01", 4);
    pos += 14;
    ++answers;
    dns_protocol_write_u16(p + 6, answers);
    return pos;
}

static uint16_t rcode(const uint8_t *p)
{
    return dns_protocol_read_u16(p + 2) & DNS_PROTOCOL_RCODE_MASK;
}

static uint32_t s_valid[LIST_VALID_WORDS];

static void reset(void)
{
    dns_engine_reset();
    memset(s_valid, 0xff, sizeof s_valid);
    dns_engine_set_list(s_image, s_valid, 1002);
}

// Plans a query for name; on DNS_LOCAL writes the answer.
static dns_action_t ask(uint8_t *p, const char *name, uint32_t now,
                        dns_plan_t *plan, size_t *len)
{
    *len = query(p, name, 1);
    const dns_action_t a = dns_engine_plan(p, *len, false, now, plan);
    if (a == DNS_LOCAL) {
        *len = dns_engine_local_reply(p, 512, *len, plan);
        assert(*len);
    }
    return a;
}

static void test_list_blocks_name_and_subdomains(void)
{
    reset();
    uint8_t p[512];
    dns_plan_t plan;
    size_t len;
    assert(ask(p, "ads.example.com", 10, &plan, &len) == DNS_LOCAL);
    assert(rcode(p) == DNS_PROTOCOL_RCODE_NXDOMAIN);
    assert(dns_protocol_read_u16(p) == 0x1234);
    assert(dns_protocol_read_u16(p + 8) == 1); // the SOA, for negative caching
    assert(ask(p, "x.ads.example.com", 10, &plan, &len) == DNS_LOCAL);
    assert(ask(p, "example.com", 10, &plan, &len) == DNS_FORWARD);
    assert(ask(p, "ads.example.com.evil", 10, &plan, &len) == DNS_FORWARD);
    assert(dns_engine_stats()->queries == 4);
    assert(dns_engine_stats()->blocked == 2);
}

// A sector that failed its CRC at boot holds nothing, even with a header
// that looks right.
static void test_invalid_sector_is_skipped(void)
{
    reset();
    uint8_t p[512];
    dns_plan_t plan;
    size_t len;
    const unsigned sector =
        list_sector_of(hash64_name("ads.example.com", 15));
    s_valid[sector / 32u] &= ~(UINT32_C(1) << (sector % 32u));
    assert(ask(p, "ads.example.com", 1, &plan, &len) == DNS_FORWARD);
    assert(ask(p, "x.tracker.test", 1, &plan, &len) == DNS_LOCAL ||
           list_sector_of(hash64_name("tracker.test", 12)) == sector);
}

static void test_rules(void)
{
    reset();
    uint8_t p[512];
    dns_plan_t plan;
    size_t len;
    assert(rules_set("Example.COM.", RULE_DENY) == RULES_OK);
    assert(ask(p, "www.example.com", 1, &plan, &len) == DNS_LOCAL);
    // Allow wins over a deny rule and over the list.
    assert(rules_set("ads.example.com", RULE_ALLOW) == RULES_OK);
    assert(ask(p, "ads.example.com", 1, &plan, &len) == DNS_FORWARD);
    assert(!plan.filter_cname); // an allow rule also allows its CNAMEs
    assert(ask(p, "other.example.com", 1, &plan, &len) == DNS_LOCAL);
    assert(rules_set("example.com", RULE_NONE) == RULES_OK);
    assert(ask(p, "www.example.com", 1, &plan, &len) == DNS_FORWARD);

    assert(rules_set("https://example.com", RULE_DENY) == RULES_INVALID);
    assert(rules_set("*.example.com", RULE_DENY) == RULES_INVALID);
    assert(rules_set("com", RULE_DENY) == RULES_INVALID);
    assert(rules_set("-a.com", RULE_DENY) == RULES_INVALID);
    assert(rules_set("a-.com", RULE_DENY) == RULES_INVALID);
    assert(rules_set("_dmarc.example.com", RULE_DENY) == RULES_OK);

    char name[32];
    for (unsigned i = 0;; ++i) {
        snprintf(name, sizeof name, "n%u.test", i);
        if (rules_set(name, RULE_DENY) == RULES_FULL) {
            assert(i == RULES_CAPACITY - 2); // two slots were taken
            break;
        }
    }
    assert(rules_set("n0.test", RULE_ALLOW) == RULES_OK); // existing name
}

static void test_forward_and_cname(void)
{
    reset();
    uint8_t p[512];
    dns_plan_t plan;
    size_t len, out;

    assert(ask(p, "www.example.com", 5, &plan, &len) == DNS_FORWARD);
    assert(plan.filter_cname);
    dns_forwarded_t q = dns_engine_forwarded(&plan, 0xbeef);
    size_t rlen = reply(p, len, 0xbeef, NULL);
    assert(dns_engine_reply(p, 512, rlen, &q, false, 5, &out) ==
           DNS_REPLY_PASS);
    assert(out == rlen && dns_protocol_read_u16(p) == 0x1234);

    // A CNAME into the list turns the answer into an NXDOMAIN.
    assert(ask(p, "cdn.example.com", 6, &plan, &len) == DNS_FORWARD);
    q = dns_engine_forwarded(&plan, 0x0101);
    rlen = reply(p, len, 0x0101, "x.tracker.test");
    assert(dns_engine_reply(p, 512, rlen, &q, false, 6, &out) ==
           DNS_REPLY_BLOCKED);
    assert(rcode(p) == DNS_PROTOCOL_RCODE_NXDOMAIN);
    assert(dns_protocol_read_u16(p + 6) == 0); // no answers left
    const dns_blocked_t *e = dns_engine_recent(0);
    assert(e && strcmp(e->domain, "cdn.example.com") == 0 && e->via_cname);
    assert(dns_engine_stats()->blocked == 1);
    assert(dns_engine_stats()->replies == 1);

    // Not our reply: wrong ID, or a different question.
    assert(ask(p, "www.example.com", 7, &plan, &len) == DNS_FORWARD);
    q = dns_engine_forwarded(&plan, 0x2222);
    rlen = reply(p, len, 0x2223, NULL);
    assert(dns_engine_reply(p, 512, rlen, &q, false, 7, &out) ==
           DNS_REPLY_REJECTED);
    len = query(p, "www.example.org", 1);
    rlen = reply(p, len, 0x2222, NULL);
    assert(dns_engine_reply(p, 512, rlen, &q, false, 7, &out) ==
           DNS_REPLY_REJECTED);

    // Too large for the buffer: the client is told to retry over TCP.
    len = query(p, "www.example.com", 1);
    rlen = reply(p, len, 0x2222, NULL);
    assert(dns_engine_reply(p, 512, rlen, &q, true, 7, &out) ==
           DNS_REPLY_PASS);
    assert(dns_protocol_read_u16(p + 2) & DNS_PROTOCOL_FLAG_TC);
    assert(dns_protocol_read_u16(p + 6) == 0);

    // SERVFAIL keeps the client's ID.
    out = dns_engine_servfail(p, 512, &q);
    assert(out == DNS_PROTOCOL_HEADER_SIZE && rcode(p) == 2 &&
           dns_protocol_read_u16(p) == 0x1234);
}

static void test_protection_and_pause(void)
{
    reset();
    uint8_t p[512];
    dns_plan_t plan;
    size_t len;
    uint32_t left;

    dns_engine_set_protection(false);
    assert(ask(p, "ads.example.com", 100, &plan, &len) == DNS_FORWARD);
    assert(!plan.filter_cname);
    dns_engine_set_protection(true);
    assert(ask(p, "ads.example.com", 100, &plan, &len) == DNS_LOCAL);

    assert(!dns_engine_pause(0, 100));
    assert(!dns_engine_pause(DNS_MAX_PAUSE_MINUTES + 1, 100));
    assert(dns_engine_pause(5, 100));
    assert(!dns_engine_protection(100, &left) && left == 300);
    assert(ask(p, "ads.example.com", 399, &plan, &len) == DNS_FORWARD);
    assert(ask(p, "ads.example.com", 400, &plan, &len) == DNS_LOCAL);
    assert(dns_engine_protection(401, &left) && left == 0);
}

static void test_local_answers(void)
{
    reset();
    uint8_t p[512];
    dns_plan_t plan;
    size_t len = query(p, "example.com", DNS_PROTOCOL_TYPE_AXFR);
    assert(dns_engine_plan(p, len, false, 1, &plan) == DNS_LOCAL);
    assert(plan.rcode == DNS_PROTOCOL_RCODE_REFUSED);

    len = query(p, "resolver.arpa", 64);
    assert(dns_engine_plan(p, len, false, 1, &plan) == DNS_LOCAL);
    assert(plan.rcode == 0);

    len = query(p, "example.com", 1);
    dns_protocol_write_u16(p + 2, DNS_PROTOCOL_FLAG_QR); // a reply, not a query
    assert(dns_engine_plan(p, len, false, 1, &plan) == DNS_DROP);
    assert(dns_engine_plan(p, 11, false, 1, &plan) == DNS_DROP);
}

static void test_recent_list(void)
{
    reset();
    uint8_t p[512];
    dns_plan_t plan;
    size_t len;
    char name[32];
    assert(dns_engine_recent(0) == NULL);
    ask(p, "ads.example.com", 1, &plan, &len);
    ask(p, "x.tracker.test", 2, &plan, &len);
    ask(p, "ads.example.com", 3, &plan, &len);
    assert(strcmp(dns_engine_recent(0)->domain, "ads.example.com") == 0);
    assert(dns_engine_recent(0)->hits == 2);
    assert(dns_engine_recent(0)->last_seen_s == 3);
    assert(strcmp(dns_engine_recent(1)->domain, "x.tracker.test") == 0);
    assert(dns_engine_recent(2) == NULL);

    // Only the newest DNS_RECENT_COUNT names stay.
    for (unsigned i = 0; i < DNS_RECENT_COUNT + 5; ++i) {
        snprintf(name, sizeof name, "n%u.tracker.test", i);
        ask(p, name, 10 + i, &plan, &len);
    }
    snprintf(name, sizeof name, "n%u.tracker.test", DNS_RECENT_COUNT + 4);
    assert(strcmp(dns_engine_recent(0)->domain, name) == 0);
    assert(dns_engine_recent(DNS_RECENT_COUNT - 1) != NULL);
    assert(dns_engine_recent(DNS_RECENT_COUNT) == NULL);
}

static void test_without_list(void)
{
    dns_engine_reset();
    uint8_t p[512];
    dns_plan_t plan;
    size_t len;
    assert(!dns_engine_can_block());
    assert(ask(p, "ads.example.com", 1, &plan, &len) == DNS_FORWARD);
    assert(rules_set("example.com", RULE_DENY) == RULES_OK);
    assert(dns_engine_can_block());
    assert(ask(p, "ads.example.com", 1, &plan, &len) == DNS_LOCAL);
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    FILE *f = fopen(argv[1], "rb");
    assert(f);
    s_image = malloc(LIST_IMAGE_SIZE);
    assert(fread(s_image, 1, LIST_IMAGE_SIZE, f) == LIST_IMAGE_SIZE);
    fclose(f);

    test_list_blocks_name_and_subdomains();
    test_invalid_sector_is_skipped();
    test_rules();
    test_forward_and_cname();
    test_protection_and_pause();
    test_local_answers();
    test_recent_list();
    test_without_list();
    free(s_image);
    puts("engine: ok");
    return 0;
}
