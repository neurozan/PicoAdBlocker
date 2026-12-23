#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "dns_protocol.h"

static size_t make_query(uint8_t *pkt, size_t cap, const char *domain,
                         uint16_t qtype, uint16_t qclass)
{
    memset(pkt, 0, cap);
    dns_protocol_write_u16(pkt, 0x1234);
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_RD);
    dns_protocol_write_u16(pkt + 4, 1);

    size_t pos = DNS_PROTOCOL_HEADER_SIZE;
    const char *label = domain;
    while (*label) {
        const char *dot = strchr(label, '.');
        const size_t len = dot ? (size_t)(dot - label) : strlen(label);
        assert(len > 0 && len <= 63);
        assert(pos + 1 + len + 5 <= cap);
        pkt[pos++] = (uint8_t)len;
        memcpy(pkt + pos, label, len);
        pos += len;
        if (!dot) {
            break;
        }
        label = dot + 1;
    }
    pkt[pos++] = 0;
    dns_protocol_write_u16(pkt + pos, qtype);
    pos += 2;
    dns_protocol_write_u16(pkt + pos, qclass);
    pos += 2;
    return pos;
}

static size_t append_opt(uint8_t *pkt, size_t cap, size_t pos,
                         uint16_t udp_payload, uint8_t version,
                         bool dnssec_ok, const uint8_t *options,
                         size_t options_len)
{
    assert(options_len <= UINT16_MAX);
    assert(pos + 11U + options_len <= cap);
    dns_protocol_write_u16(pkt + 10, 1);
    pkt[pos++] = 0;
    dns_protocol_write_u16(pkt + pos, DNS_PROTOCOL_TYPE_OPT);
    pos += 2;
    dns_protocol_write_u16(pkt + pos, udp_payload);
    pos += 2;
    pkt[pos++] = 0; // extended RCODE
    pkt[pos++] = version;
    pkt[pos++] = dnssec_ok ? 0x80U : 0U;
    pkt[pos++] = 0; // EDNS flags low byte
    dns_protocol_write_u16(pkt + pos, (uint16_t)options_len);
    pos += 2;
    if (options_len != 0) {
        memcpy(pkt + pos, options, options_len);
        pos += options_len;
    }
    return pos;
}


static size_t append_wire_name(uint8_t *pkt, size_t cap, size_t pos,
                               const char *domain)
{
    const char *label = domain;
    while (*label) {
        const char *dot = strchr(label, '.');
        const size_t label_len = dot ? (size_t)(dot - label) : strlen(label);
        assert(label_len > 0U && label_len <= 63U);
        assert(pos + 1U + label_len < cap);
        pkt[pos++] = (uint8_t)label_len;
        memcpy(pkt + pos, label, label_len);
        pos += label_len;
        if (!dot) {
            break;
        }
        label = dot + 1;
    }
    assert(pos < cap);
    pkt[pos++] = 0;
    return pos;
}

static size_t append_a_answer(uint8_t *pkt, size_t cap, size_t pos)
{
    assert(pos + 16U <= cap);
    pkt[pos++] = 0xc0U;
    pkt[pos++] = DNS_PROTOCOL_HEADER_SIZE;
    dns_protocol_write_u16(pkt + pos, 1U); pos += 2;
    dns_protocol_write_u16(pkt + pos, DNS_PROTOCOL_CLASS_IN); pos += 2;
    pkt[pos++] = 0; pkt[pos++] = 0; pkt[pos++] = 0; pkt[pos++] = 60;
    dns_protocol_write_u16(pkt + pos, 4U); pos += 2;
    pkt[pos++] = 192U; pkt[pos++] = 0U; pkt[pos++] = 2U; pkt[pos++] = 1U;
    dns_protocol_write_u16(pkt + 6,
        (uint16_t)(dns_protocol_read_u16(pkt + 6) + 1U));
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RA);
    return pos;
}

static size_t append_cname_answer(uint8_t *pkt, size_t cap, size_t pos,
                                  const uint8_t *rdata, size_t rdlen)
{
    assert(rdlen <= UINT16_MAX);
    assert(pos + 12U + rdlen <= cap);

    // Owner = compression pointer to the Question QNAME at offset 12.
    pkt[pos++] = 0xc0U;
    pkt[pos++] = DNS_PROTOCOL_HEADER_SIZE;
    dns_protocol_write_u16(pkt + pos, DNS_PROTOCOL_TYPE_CNAME); pos += 2;
    dns_protocol_write_u16(pkt + pos, DNS_PROTOCOL_CLASS_IN); pos += 2;
    pkt[pos++] = 0; pkt[pos++] = 0; pkt[pos++] = 0; pkt[pos++] = 60;
    dns_protocol_write_u16(pkt + pos, (uint16_t)rdlen); pos += 2;
    memcpy(pkt + pos, rdata, rdlen);
    pos += rdlen;

    dns_protocol_write_u16(pkt + 6,
        (uint16_t)(dns_protocol_read_u16(pkt + 6) + 1U));
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RA);
    return pos;
}

static size_t append_named_cname(uint8_t *pkt, size_t cap, size_t pos,
                                   const char *owner, const char *target)
{
    pos = append_wire_name(pkt, cap, pos, owner);
    assert(pos + 10U <= cap);
    dns_protocol_write_u16(pkt + pos, DNS_PROTOCOL_TYPE_CNAME); pos += 2U;
    dns_protocol_write_u16(pkt + pos, DNS_PROTOCOL_CLASS_IN); pos += 2U;
    memset(pkt + pos, 0, 4U); pos += 4U;
    const size_t rdlen_at = pos; pos += 2U;
    const size_t start = pos;
    pos = append_wire_name(pkt, cap, pos, target);
    dns_protocol_write_u16(pkt + rdlen_at, (uint16_t)(pos - start));
    dns_protocol_write_u16(pkt + 6,
        (uint16_t)(dns_protocol_read_u16(pkt + 6) + 1U));
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RA);
    return pos;
}

typedef struct {
    unsigned count;
    char last[DNS_PROTOCOL_MAX_NAME_TEXT + 1U];
    const char *stop_on;
} cname_visit_state_t;

static bool record_cname(const char *target, void *ctx)
{
    cname_visit_state_t *state = (cname_visit_state_t *)ctx;
    ++state->count;
    strcpy(state->last, target);
    return !state->stop_on || strcmp(target, state->stop_on) != 0;
}

static void make_long_name(char *out, size_t a, size_t b, size_t c, size_t d)
{
    size_t pos = 0;
    const size_t labels[] = {a, b, c, d};
    for (size_t i = 0; i < 4; ++i) {
        if (i != 0) {
            out[pos++] = '.';
        }
        memset(out + pos, (int)('a' + i), labels[i]);
        pos += labels[i];
    }
    out[pos] = '\0';
}

static uint32_t prng(uint32_t *state)
{
    *state = *state * UINT32_C(1664525) + UINT32_C(1013904223);
    return *state;
}

static void test_parse_and_policy(void)
{
    uint8_t pkt[512];
    dns_question_t q;
    size_t len = make_query(pkt, sizeof(pkt), "Foo.Example.COM", 1, 1);

    assert(dns_protocol_parse_question(pkt, len, &q));
    assert(strcmp(q.domain, "foo.example.com") == 0);
    assert(q.qtype == 1 && q.qclass == 1);

    // Missing QNAME terminator with no later zero byte must be rejected.
    memset(pkt, 0xaa, sizeof(pkt));
    dns_protocol_write_u16(pkt + 4, 1);
    size_t p = DNS_PROTOCOL_HEADER_SIZE;
    pkt[p++] = 1; pkt[p++] = 'a';
    pkt[p++] = 3; memcpy(pkt + p, "com", 3); p += 3;
    pkt[p++] = 1; pkt[p++] = 'x';
    pkt[p++] = 1; pkt[p++] = 'y';
    assert(!dns_protocol_parse_question(pkt, p, &q));

    // Unsupported bytes inside a DNS label are rejected deterministically.
    const uint8_t invalid_label_bytes[] = {0x20, 0x1f, 0x7f, 0xc3, '.'};
    for (size_t i = 0; i < sizeof(invalid_label_bytes); ++i) {
        memset(pkt, 0, sizeof(pkt));
        dns_protocol_write_u16(pkt + 4, 1);
        p = DNS_PROTOCOL_HEADER_SIZE;
        pkt[p++] = 3;
        pkt[p++] = 'a';
        pkt[p++] = invalid_label_bytes[i];
        pkt[p++] = 'b';
        pkt[p++] = 0;
        dns_protocol_write_u16(pkt + p, 1); p += 2;
        dns_protocol_write_u16(pkt + p, 1); p += 2;
        assert(!dns_protocol_parse_question(pkt, p, &q));
    }

    // Hostname-style service labels, underscores and hyphens remain supported.
    len = make_query(pkt, sizeof(pkt), "_http._tcp.foo-bar.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    assert(strcmp(q.domain, "_http._tcp.foo-bar.example.com") == 0);

    // DNS textual name limit is exactly 253 bytes.
    char domain[256];
    make_long_name(domain, 63, 63, 63, 61);
    assert(strlen(domain) == DNS_PROTOCOL_MAX_NAME_TEXT);
    len = make_query(pkt, sizeof(pkt), domain, 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    assert(strlen(q.domain) == DNS_PROTOCOL_MAX_NAME_TEXT);

    make_long_name(domain, 63, 63, 63, 62);
    assert(strlen(domain) == DNS_PROTOCOL_MAX_NAME_TEXT + 1U);
    len = make_query(pkt, sizeof(pkt), domain, 1, 1);
    assert(!dns_protocol_parse_question(pkt, len, &q));

    // Every strict prefix of a valid Question must be rejected.
    len = make_query(pkt, sizeof(pkt), "truncate.example.com", 1, 1);
    for (size_t cut = 0; cut < len; ++cut) {
        assert(!dns_protocol_parse_question(pkt, cut, &q));
    }
    assert(dns_protocol_parse_question(pkt, len, &q));
}

static void test_edns(void)
{
    uint8_t pkt[512];
    dns_question_t q;
    dns_edns_t edns;

    size_t len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_NONE);

    // Valid EDNS0, DO preservation, and lower clamp to 512.
    len = append_opt(pkt, sizeof(pkt), q.question_end, 123, 0, true, NULL, 0);
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_V0);
    assert(edns.dnssec_ok);
    dns_protocol_clamp_edns_udp_payload(pkt, q.question_end);
    assert(dns_protocol_read_u16(pkt + q.question_end + 3U) ==
           DNS_PROTOCOL_MIN_UDP_PAYLOAD);

    // Upper clamp to the conservative EDNS payload, independently of the buffer.
    len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    len = append_opt(pkt, sizeof(pkt), q.question_end, 8192, 0, false, NULL, 0);
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_V0);
    dns_protocol_clamp_edns_udp_payload(pkt, q.question_end);
    assert(dns_protocol_read_u16(pkt + q.question_end + 3U) ==
           DNS_PROTOCOL_MAX_EDNS_UDP_PAYLOAD);

    // Well-formed options are accepted; a mismatched RDLEN is an OPT error.
    const uint8_t empty_option[] = {0x00, 0x01, 0x00, 0x00};
    len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    len = append_opt(pkt, sizeof(pkt), q.question_end, 1232, 0, false,
                     empty_option, sizeof(empty_option));
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_V0);
    dns_protocol_write_u16(pkt + q.question_end + 9U, 5);
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_MALFORMED_OPT);
    size_t malformed_out = dns_protocol_make_local_response(
        pkt, sizeof(pkt), len, q.question_end,
        DNS_PROTOCOL_RCODE_FORMERR, &edns);
    assert(malformed_out == q.question_end + 11U);
    assert((dns_protocol_read_u16(pkt + 2) & DNS_PROTOCOL_RCODE_MASK) ==
           DNS_PROTOCOL_RCODE_FORMERR);
    assert(dns_protocol_read_u16(pkt + 10) == 1);

    // Unknown EDNS version produces BADVERS via extended RCODE and keeps DO.
    len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    len = append_opt(pkt, sizeof(pkt), q.question_end, 1232, 1, true, NULL, 0);
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_BAD_VERSION);
    const size_t out = dns_protocol_make_local_response(
        pkt, sizeof(pkt), len, q.question_end,
        DNS_PROTOCOL_RCODE_BADVERS, &edns);
    assert(out == q.question_end + 11U);
    assert((dns_protocol_read_u16(pkt + 2) & DNS_PROTOCOL_RCODE_MASK) == 0);
    assert(dns_protocol_read_u16(pkt + 10) == 1);
    assert(pkt[q.question_end] == 0);
    assert(dns_protocol_read_u16(pkt + q.question_end + 1U) ==
           DNS_PROTOCOL_TYPE_OPT);
    assert(dns_protocol_read_u16(pkt + q.question_end + 3U) ==
           DNS_PROTOCOL_MAX_EDNS_UDP_PAYLOAD);
    assert(pkt[q.question_end + 5U] == 1U); // extended RCODE = BADVERS >> 4
    assert(pkt[q.question_end + 6U] == 0U); // response EDNS version 0
    assert(pkt[q.question_end + 7U] == 0x80U); // DO preserved
    assert(dns_protocol_read_u16(pkt + q.question_end + 9U) == 0);

    // A local block with valid EDNS0 carries EDE 15 and preserves DO.
    len = make_query(pkt, sizeof(pkt), "blocked.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    len = append_opt(pkt, sizeof(pkt), q.question_end, 1400, 0, true, NULL, 0);
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_V0);
    const size_t nx_out = dns_protocol_make_local_response(
        pkt, sizeof(pkt), len, q.question_end,
        DNS_PROTOCOL_RCODE_NXDOMAIN, &edns);
    assert(nx_out == q.question_end + DNS_PROTOCOL_BLOCK_SOA_SIZE + 17U);
    assert((dns_protocol_read_u16(pkt + 2) & DNS_PROTOCOL_RCODE_MASK) ==
           DNS_PROTOCOL_RCODE_NXDOMAIN);
    assert(dns_protocol_read_u16(pkt + 6) == 0);
    assert(dns_protocol_read_u16(pkt + 8) == 1);
    assert(dns_protocol_read_u16(pkt + 10) == 1);
    assert(pkt[q.question_end + DNS_PROTOCOL_BLOCK_SOA_SIZE + 7U] == 0x80U);
    // The SOA is owned by the Question name and sets a 60 s negative TTL.
    const uint8_t expected_soa[DNS_PROTOCOL_BLOCK_SOA_SIZE] = {
        0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22, 0, 0,
        0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 0x02, 0x58,
        0, 0x09, 0x3a, 0x80, 0, 0, 0, 60};
    assert(memcmp(pkt + q.question_end, expected_soa, sizeof(expected_soa)) == 0);

    // Unsupported query shapes around the Question/Additional boundary.
    len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    dns_protocol_write_u16(pkt + 6, 1);
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_MALFORMED);

    len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    dns_protocol_write_u16(pkt + 10, 2);
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_MALFORMED);

    len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    pkt[len++] = 0xaa;
    assert(dns_protocol_parse_edns_request(pkt, len, q.question_end, &edns) ==
           DNS_EDNS_MALFORMED);
}

static void test_root_question(void)
{
    const uint16_t types[] = {2U, 48U}; // NS and DNSKEY.
    for (size_t t = 0; t < sizeof(types) / sizeof(types[0]); ++t) {
        uint8_t pkt[256];
        const size_t len = make_query(pkt, sizeof(pkt), "", types[t], 1U);
        assert(len == DNS_PROTOCOL_HEADER_SIZE + 5U);
        assert(pkt[DNS_PROTOCOL_HEADER_SIZE] == 0U);
        dns_question_t q;
        // A root terminator alone is not enough: QTYPE/QCLASS must be complete.
        for (size_t cut = 0; cut < len; ++cut) {
            assert(!dns_protocol_parse_question(pkt, cut, &q));
        }
        assert(dns_protocol_parse_question(pkt, len, &q));
        assert(q.domain[0] == '\0');
        assert(q.qtype == types[t] && q.qclass == 1U);
        assert(q.question_end == len);
        const uint64_t fp = dns_protocol_question_fingerprint(&q);

        dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RA);
        dns_question_t matched;
        assert(dns_protocol_response_question_matches(pkt, len, fp, &matched));
        assert(matched.question_end == len);
        dns_protocol_write_u16(pkt + len - 4U, types[t] == 2U ? 48U : 2U);
        assert(!dns_protocol_response_question_matches(pkt, len, fp, &matched));
        dns_protocol_write_u16(pkt + len - 4U, types[t]);
        dns_protocol_write_u16(pkt + len - 2U, 3U);
        assert(!dns_protocol_response_question_matches(pkt, len, fp, &matched));
        dns_protocol_write_u16(pkt + len - 2U, 1U);

        const size_t edns_len = append_opt(pkt, sizeof(pkt), len,
                                          1232U, 0U, true, NULL, 0U);
        dns_edns_t edns;
        assert(dns_protocol_parse_edns_request(pkt, edns_len, len, &edns) ==
               DNS_EDNS_V0);
        assert(edns.dnssec_ok);
        assert(dns_protocol_response_question_matches(pkt, edns_len, fp, &matched));
        assert(matched.question_end == len);
    }
}

static void test_fingerprint_correlation(void)
{
    uint8_t pkt[512];
    dns_question_t q;
    size_t len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    const uint64_t fp = dns_protocol_question_fingerprint(&q);

    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RA);
    dns_question_t matched;
    assert(dns_protocol_response_question_matches(pkt, len, fp, &matched));
    assert(matched.question_end == q.question_end);

    // Domain, QTYPE and QCLASS are all part of the fingerprint.
    len = make_query(pkt, sizeof(pkt), "other.example.com", 1, 1);
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RA);
    assert(!dns_protocol_response_question_matches(pkt, len, fp, &matched));
    assert(matched.question_end == 0U);

    len = make_query(pkt, sizeof(pkt), "example.com", 28, 1);
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RA);
    assert(!dns_protocol_response_question_matches(pkt, len, fp, &matched));
    assert(matched.question_end == 0U);

    len = make_query(pkt, sizeof(pkt), "example.com", 1, 3);
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RA);
    assert(!dns_protocol_response_question_matches(pkt, len, fp, &matched));
    assert(matched.question_end == 0U);

    // Some resolvers omit the Question on error replies; accept that fallback.
    memset(pkt, 0, sizeof(pkt));
    dns_protocol_write_u16(pkt + 2,
        DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_RCODE_SERVFAIL);
    assert(dns_protocol_response_question_matches(
        pkt, DNS_PROTOCOL_HEADER_SIZE, fp, &matched));
    assert(matched.question_end == 0U);

    // QDCOUNT=0 + NOERROR is not a valid correlation fallback.
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_QR);
    assert(!dns_protocol_response_question_matches(
        pkt, DNS_PROTOCOL_HEADER_SIZE, fp, &matched));
    assert(matched.question_end == 0U);
}

static void test_local_response(void)
{
    uint8_t pkt[512];
    dns_question_t q;
    const size_t len = make_query(pkt, sizeof(pkt), "ads.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));

    const uint16_t original_id = 0xbeef;
    const uint16_t original_flags =
        UINT16_C(0x1000) | DNS_PROTOCOL_FLAG_RD | DNS_PROTOCOL_FLAG_CD;
    dns_protocol_write_u16(pkt, original_id);
    dns_protocol_write_u16(pkt + 2, original_flags);

    uint8_t question_copy[512];
    const size_t question_len = q.question_end - DNS_PROTOCOL_HEADER_SIZE;
    memcpy(question_copy, pkt + DNS_PROTOCOL_HEADER_SIZE, question_len);

    const size_t out = dns_protocol_make_local_response(
        pkt, sizeof(pkt), len, q.question_end,
        DNS_PROTOCOL_RCODE_NXDOMAIN, NULL);
    assert(out == q.question_end + DNS_PROTOCOL_BLOCK_SOA_SIZE);
    assert(dns_protocol_read_u16(pkt) == original_id);
    assert(dns_protocol_read_u16(pkt + 4) == 1);
    assert(dns_protocol_read_u16(pkt + 6) == 0);
    assert(dns_protocol_read_u16(pkt + 8) == 1);
    assert(dns_protocol_read_u16(pkt + 10) == 0);
    assert(memcmp(pkt + DNS_PROTOCOL_HEADER_SIZE, question_copy, question_len) == 0);

    const uint16_t flags = dns_protocol_read_u16(pkt + 2);
    assert((flags & DNS_PROTOCOL_FLAG_QR) != 0);
    assert((flags & DNS_PROTOCOL_FLAG_RA) != 0);
    assert((flags & DNS_PROTOCOL_FLAG_RD) == (original_flags & DNS_PROTOCOL_FLAG_RD));
    assert((flags & DNS_PROTOCOL_FLAG_CD) == (original_flags & DNS_PROTOCOL_FLAG_CD));
    assert((flags & DNS_PROTOCOL_FLAG_OPCODE) ==
           (original_flags & DNS_PROTOCOL_FLAG_OPCODE));
    assert((flags & DNS_PROTOCOL_RCODE_MASK) == DNS_PROTOCOL_RCODE_NXDOMAIN);

    // Before a Question is validated, local errors are safe header-only replies.
    size_t fresh_len = make_query(pkt, sizeof(pkt), "example.com", 1, 1);
    dns_protocol_write_u16(pkt + 2, UINT16_C(0x2800) | DNS_PROTOCOL_FLAG_RD);
    const size_t header_only = dns_protocol_make_local_response(
        pkt, sizeof(pkt), fresh_len, 0, DNS_PROTOCOL_RCODE_NOTIMP, NULL);
    assert(header_only == DNS_PROTOCOL_HEADER_SIZE);
    assert(dns_protocol_read_u16(pkt + 4) == 0);
    assert((dns_protocol_read_u16(pkt + 2) & DNS_PROTOCOL_FLAG_OPCODE) ==
           UINT16_C(0x2800));
    assert((dns_protocol_read_u16(pkt + 2) & DNS_PROTOCOL_RCODE_MASK) ==
           DNS_PROTOCOL_RCODE_NOTIMP);

    // Timeout path: a 12-byte request header is enough to build a deterministic
    // SERVFAIL while preserving the original transaction ID and RD/CD bits.
    memset(pkt, 0, DNS_PROTOCOL_HEADER_SIZE);
    dns_protocol_write_u16(pkt, UINT16_C(0x1234));
    dns_protocol_write_u16(pkt + 2, DNS_PROTOCOL_FLAG_RD | DNS_PROTOCOL_FLAG_CD);
    const size_t timeout_out = dns_protocol_make_local_response(
        pkt, sizeof(pkt), DNS_PROTOCOL_HEADER_SIZE, 0,
        DNS_PROTOCOL_RCODE_SERVFAIL, NULL);
    assert(timeout_out == DNS_PROTOCOL_HEADER_SIZE);
    assert(dns_protocol_read_u16(pkt) == UINT16_C(0x1234));
    assert(dns_protocol_read_u16(pkt + 4) == 0);
    const uint16_t timeout_flags = dns_protocol_read_u16(pkt + 2);
    assert((timeout_flags & DNS_PROTOCOL_FLAG_QR) != 0);
    assert((timeout_flags & DNS_PROTOCOL_FLAG_RA) != 0);
    assert((timeout_flags & DNS_PROTOCOL_FLAG_RD) != 0);
    assert((timeout_flags & DNS_PROTOCOL_FLAG_CD) != 0);
    assert((timeout_flags & DNS_PROTOCOL_RCODE_MASK) ==
           DNS_PROTOCOL_RCODE_SERVFAIL);
}


static void test_local_ede_wire_format_and_capacity(void)
{
    const uint16_t rcodes[] = {0U, 1U, 2U, 3U, 4U, 5U, 16U};
    uint8_t pkt[512], before[512];
    char domain[254];
    make_long_name(domain, 63U, 63U, 63U, 61U);
    for (size_t r = 0; r < sizeof(rcodes) / sizeof(rcodes[0]); ++r) {
        for (unsigned mode = 0; mode < 3U; ++mode) {
            const size_t question_end = make_query(pkt, sizeof(pkt), domain, 28U, 1U);
            size_t len = question_end;
            dns_edns_t edns = {.state = DNS_EDNS_NONE};
            if (mode) {
                len = append_opt(pkt, sizeof(pkt), len, 1232U, 0U, mode == 2U, NULL, 0U);
                assert(dns_protocol_parse_edns_request(pkt, len, question_end, &edns) == DNS_EDNS_V0);
            }
            const bool blocked = rcodes[r] == DNS_PROTOCOL_RCODE_NXDOMAIN;
            const bool blocked_ede = mode && blocked;
            const size_t soa = blocked ? DNS_PROTOCOL_BLOCK_SOA_SIZE : 0U;
            const size_t expected = question_end + soa + (mode ? 11U : 0U) +
                (blocked_ede ? 6U : 0U);
            if (blocked) {
                memcpy(before, pkt, sizeof(pkt));
                assert(dns_protocol_make_local_response(pkt, expected - 1U, len,
                    question_end, rcodes[r], &edns) == 0U);
                assert(memcmp(before, pkt, sizeof(pkt)) == 0);
            }
            assert(dns_protocol_make_local_response(pkt, expected, len,
                question_end, rcodes[r], &edns) == expected);
            assert(dns_protocol_read_u16(pkt) == 0x1234U);
            assert((dns_protocol_read_u16(pkt + 2U) & DNS_PROTOCOL_RCODE_MASK) == (rcodes[r] & 15U));
            assert(dns_protocol_read_u16(pkt + 8U) == (blocked ? 1U : 0U));
            assert(dns_protocol_read_u16(pkt + 10U) == (mode != 0U));
            if (blocked) {
                assert(dns_protocol_read_u16(pkt + question_end) == 0xc00cU);
                assert(dns_protocol_read_u16(pkt + question_end + 2U) == DNS_PROTOCOL_TYPE_SOA);
            }
            if (mode) {
                const uint8_t *opt = pkt + question_end + soa;
                assert(opt[5] == (uint8_t)(rcodes[r] >> 4));
                assert(opt[7] == (mode == 2U ? 0x80U : 0U));
                assert(dns_protocol_read_u16(opt + 9U) == (blocked_ede ? 6U : 0U));
                if (blocked_ede) {
                    const uint8_t expected_ede[] = {0U, 15U, 0U, 2U, 0U, 15U};
                    assert(memcmp(opt + 11U, expected_ede, sizeof(expected_ede)) == 0);
                }
                if (!blocked) {
                    dns_edns_t parsed;
                    assert(dns_protocol_parse_edns_request(pkt, expected, question_end, &parsed) == DNS_EDNS_V0);
                    assert(parsed.dnssec_ok == (mode == 2U));
                }
            }
        }
    }
}

// Raw-wire fixtures start with an independently parsed sole Question. The
// transport path instead reuses the Question returned by correlation.
static dns_response_scan_result_t inspect_packet(
    const uint8_t *packet, size_t len, size_t question_end,
    dns_protocol_cname_visitor_t visitor, void *ctx)
{
    dns_question_t question;
    if (!dns_protocol_parse_question(packet, len, &question) ||
        question.question_end != question_end) {
        return DNS_RESPONSE_SCAN_MALFORMED;
    }
    return dns_protocol_inspect_response(packet, len, &question, visitor, ctx);
}

static void test_cname_inspection(void)
{
    uint8_t pkt[512];
    dns_question_t q;

    // Uncompressed target is normalized to lower case and visited.
    size_t len = make_query(pkt, sizeof(pkt), "www.site.test", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    uint8_t rdata[256];
    size_t rlen = append_wire_name(
        rdata, sizeof(rdata), 0, "Tracker.Example.COM");
    len = append_cname_answer(pkt, sizeof(pkt), len, rdata, rlen);

    cname_visit_state_t state = {0};
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_OK);
    assert(state.count == 1U);
    assert(strcmp(state.last, "tracker.example.com") == 0);

    // CNAME filtering is Internet-class only.
    const size_t answer_class = q.question_end + 4U;
    dns_protocol_write_u16(pkt + answer_class, 3U);
    state = (cname_visit_state_t) {0};
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_OK);
    assert(state.count == 0U);
    dns_protocol_write_u16(pkt + answer_class, DNS_PROTOCOL_CLASS_IN);

    // The visitor can stop on the first blocked target.
    state = (cname_visit_state_t) {.stop_on = "tracker.example.com"};
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_STOPPED);
    assert(state.count == 1U);

    // Compressed CNAME RDATA: "tracker" + pointer to example.com in Question.
    len = make_query(pkt, sizeof(pkt), "www.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    rdata[0] = 7;
    memcpy(rdata + 1, "TRACKER", 7);
    rdata[8] = 0xc0U;
    rdata[9] = 16U; // Question offset of the "example" label.
    len = append_cname_answer(pkt, sizeof(pkt), len, rdata, 10U);
    state = (cname_visit_state_t) {0};
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_OK);
    assert(state.count == 1U);
    assert(strcmp(state.last, "tracker.example.com") == 0);

    // Unrelated Answer RRs are skipped before later CNAMEs.
    len = make_query(pkt, sizeof(pkt), "www.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    len = append_a_answer(pkt, sizeof(pkt), len);
    rlen = append_wire_name(rdata, sizeof(rdata), 0, "ads.example.net");
    len = append_cname_answer(pkt, sizeof(pkt), len, rdata, rlen);
    state = (cname_visit_state_t) {0};
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_OK);
    assert(state.count == 1U);
    assert(strcmp(state.last, "ads.example.net") == 0);

    // Structurally valid but non-hostname label: do not visit or reject it.
    len = make_query(pkt, sizeof(pkt), "www.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    rdata[0] = 3; rdata[1] = 'a'; rdata[2] = 0x80U; rdata[3] = 'b';
    rdata[4] = 0;
    len = append_cname_answer(pkt, sizeof(pkt), len, rdata, 5U);
    state = (cname_visit_state_t) {0};
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_OK);
    assert(state.count == 0U);

    // Compression pointers must refer backwards to a prior occurrence.
    // Point at a valid encoded name placed later in the same RDATA.
    len = make_query(pkt, sizeof(pkt), "www.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    const size_t forward_answer_start = len;
    const size_t forward_rdata_offset = forward_answer_start + 12U;
    const size_t forward_target_offset = forward_rdata_offset + 2U;
    assert(forward_target_offset < 0x4000U);
    rdata[0] = (uint8_t)(0xc0U | ((forward_target_offset >> 8) & 0x3fU));
    rdata[1] = (uint8_t)forward_target_offset;
    rdata[2] = 3U;
    memcpy(rdata + 3, "ads", 3U);
    rdata[6] = 0U;
    len = append_cname_answer(pkt, sizeof(pkt), len, rdata, 7U);
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_MALFORMED);

    // Nor into the header, which holds no name: an ID of zero would read as the
    // root. The last offset is "example.com" in the Question, which is fine.
    for (unsigned offset = 0; offset <= DNS_PROTOCOL_HEADER_SIZE; ++offset) {
        const bool in_header = offset < DNS_PROTOCOL_HEADER_SIZE;
        len = make_query(pkt, sizeof(pkt), "www.example.com", 1, 1);
        assert(dns_protocol_parse_question(pkt, len, &q));
        rdata[0] = 0xc0U;
        rdata[1] = (uint8_t)(in_header ? offset : DNS_PROTOCOL_HEADER_SIZE + 4U);
        len = append_cname_answer(pkt, sizeof(pkt), len, rdata, 2U);
        dns_protocol_write_u16(pkt, 0U);
        const dns_response_scan_result_t scan =
            inspect_packet(pkt, len, q.question_end, record_cname, &state);
        assert(scan == (in_header ? DNS_RESPONSE_SCAN_MALFORMED : DNS_RESPONSE_SCAN_OK));
    }

    // Compression loop inside CNAME RDATA is malformed, not followable.
    len = make_query(pkt, sizeof(pkt), "www.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    const size_t answer_start = len;
    const size_t rdata_offset = answer_start + 12U;
    assert(rdata_offset < 0x4000U);
    rdata[0] = (uint8_t)(0xc0U | ((rdata_offset >> 8) & 0x3fU));
    rdata[1] = (uint8_t)rdata_offset;
    len = append_cname_answer(pkt, sizeof(pkt), len, rdata, 2U);
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_MALFORMED);

    // RDLENGTH must contain exactly one encoded domain name.
    len = make_query(pkt, sizeof(pkt), "www.example.com", 1, 1);
    assert(dns_protocol_parse_question(pkt, len, &q));
    rlen = append_wire_name(rdata, sizeof(rdata), 0, "tracker.example.com");
    rdata[rlen++] = 0xaaU;
    len = append_cname_answer(pkt, sizeof(pkt), len, rdata, rlen);
    assert(inspect_packet(
               pkt, len, q.question_end, record_cname, &state) == DNS_RESPONSE_SCAN_MALFORMED);
}

static void test_cname_chain_selection(void)
{
    const uint16_t qtypes[] = {1U, DNS_PROTOCOL_TYPE_CNAME, 28U, 65U};
    for (unsigned type = 0; type < sizeof(qtypes) / sizeof(qtypes[0]); ++type) {
        for (unsigned scenario = 0; scenario < 6U; ++scenario) {
            uint8_t pkt[1024];
            size_t len = make_query(pkt, sizeof(pkt), "Safe.Example", qtypes[type], 1U);
            const size_t question_end = len;
            switch (scenario) {
            case 0:
                len = append_a_answer(pkt, sizeof(pkt), len);
                break;
            case 1:
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "SAFE.example", "Blocked.Example");
                break;
            case 2:
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "safe.example", "Alias.Example");
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "ALIAS.EXAMPLE", "blocked.example");
                break;
            case 3:
                // The second link appears before the first in the Answer section.
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "alias.example", "blocked.example");
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "safe.example", "alias.example");
                break;
            case 4:
                len = append_a_answer(pkt, sizeof(pkt), len);
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "unrelated.example", "blocked.example");
                break;
            case 5:
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "safe.example", "clean.example");
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "unrelated.example", "blocked.example");
                break;
            }
            cname_visit_state_t state = {.stop_on = "blocked.example"};
            const bool blocked = scenario >= 1U && scenario <= 3U;
            assert(inspect_packet(pkt, len, question_end,
                record_cname, &state) ==
                (blocked ? DNS_RESPONSE_SCAN_STOPPED : DNS_RESPONSE_SCAN_OK));
            const unsigned expected_visits[] = {0U, 1U, 2U, 2U, 0U, 1U};
            assert(state.count == expected_visits[scenario]);
        }
    }
}

static void test_cname_chain_limits(void)
{
    uint8_t pkt[2048];
    const uint16_t qtypes[] = {1U, DNS_PROTOCOL_TYPE_CNAME};
    for (unsigned type = 0; type < sizeof(qtypes) / sizeof(qtypes[0]); ++type) {
        // Ten links work in either wire order; an eleventh link is rejected.
        for (unsigned reverse = 0; reverse < 2U; ++reverse) {
            for (unsigned links = 10U; links <= 11U; ++links) {
                size_t len = make_query(pkt, sizeof(pkt), "n0.example", qtypes[type], 1U);
                const size_t question_end = len;
                for (unsigned i = 0; i < links; ++i) {
                    const unsigned n = reverse ? links - 1U - i : i;
                    char owner[32], target[32];
                    snprintf(owner, sizeof(owner), "n%u.example", n);
                    snprintf(target, sizeof(target), "n%u.example", n + 1U);
                    len = append_named_cname(pkt, sizeof(pkt), len, owner, target);
                }
                cname_visit_state_t state = {0};
                assert(inspect_packet(pkt, len, question_end,
                    record_cname, &state) ==
                    (links == 10U ? DNS_RESPONSE_SCAN_OK : DNS_RESPONSE_SCAN_MALFORMED));
                assert(state.count == 10U);
            }
        }
        // Self-aliases and two-name cycles cannot cause unbounded rescanning.
        for (unsigned cycle = 1U; cycle <= 2U; ++cycle) {
            size_t len = make_query(pkt, sizeof(pkt), "a.example", qtypes[type], 1U);
            const size_t question_end = len;
            len = append_named_cname(pkt, sizeof(pkt), len,
                                     "a.example", cycle == 1U ? "a.example" : "b.example");
            if (cycle == 2U) {
                len = append_named_cname(pkt, sizeof(pkt), len,
                                         "b.example", "a.example");
            }
            cname_visit_state_t state = {0};
            assert(inspect_packet(pkt, len, question_end,
                record_cname, &state) == DNS_RESPONSE_SCAN_MALFORMED);
            assert(state.count == 10U);
        }
    }
}

static void test_cname_packet_work_budget(void)
{
    static uint8_t pkt[UINT16_MAX];
    size_t len = make_query(pkt, sizeof(pkt), "example.test", 1U, 1U);
    const size_t question_end = len;
    size_t previous = DNS_PROTOCOL_HEADER_SIZE;
    for (unsigned i = 0; i < 4000U; ++i) {
        const size_t owner = len;
        len = append_a_answer(pkt, sizeof(pkt), len);
        dns_protocol_write_u16(pkt + owner, (uint16_t)(0xc000U | previous));
        if (i < 200U) { previous = owner; }
    }
    // Each name is below 256 steps, but repeatedly decoding the same long
    // pointer chain exceeds the total response budget.
    cname_visit_state_t state = {0};
    assert(inspect_packet(pkt, len, question_end,
        record_cname, &state) == DNS_RESPONSE_SCAN_MALFORMED);
    assert(inspect_packet(pkt, len, question_end,
        NULL, NULL) == DNS_RESPONSE_SCAN_OK);
}

static size_t append_opaque_rr(uint8_t *packet, size_t pos, unsigned section)
{
    packet[pos++] = 0xc0U; packet[pos++] = DNS_PROTOCOL_HEADER_SIZE;
    dns_protocol_write_u16(packet + pos, 65000U); pos += 2U;
    dns_protocol_write_u16(packet + pos, DNS_PROTOCOL_CLASS_IN); pos += 2U;
    memset(packet + pos, 0, 4U); pos += 4U;
    dns_protocol_write_u16(packet + pos, 3U); pos += 2U;
    // Unknown RDATA must stay opaque, including bytes resembling bad pointers.
    packet[pos++] = 0xc0U; packet[pos++] = 0xffU; packet[pos++] = 0U;
    dns_protocol_write_u16(packet + 6U + 2U * section, 1U);
    return pos;
}

static void test_answer_validation_and_opaque_tail(void)
{
    uint8_t packet[512];
    size_t len = make_query(packet, sizeof(packet), "safe.example", 1U, 1U);
    dns_question_t question;
    assert(dns_protocol_parse_question(packet, len, &question));
    const uint64_t fp = dns_protocol_question_fingerprint(&question);
    len = append_a_answer(packet, sizeof(packet), len);
    const size_t authority = len;
    len = append_opaque_rr(packet, len, 1U);
    const size_t additional = len;
    len = append_opaque_rr(packet, len, 2U);
    assert(dns_protocol_response_question_matches(packet, len, fp, &question));
    for (unsigned filtering = 0; filtering < 2U; ++filtering) {
        cname_visit_state_t state = {0};
        dns_protocol_cname_visitor_t visitor = filtering ? record_cname : NULL;
        assert(dns_protocol_inspect_response(packet, len, &question,
            visitor, &state) == DNS_RESPONSE_SCAN_OK);
        // Only cuts within Answer matter, and only when inspecting CNAMEs.
        for (size_t cut = question.question_end; cut < len; ++cut) {
            const dns_response_scan_result_t expected = filtering && cut < authority
                ? DNS_RESPONSE_SCAN_MALFORMED : DNS_RESPONSE_SCAN_OK;
            assert(dns_protocol_inspect_response(packet, cut, &question,
                visitor, &state) == expected);
        }
        dns_protocol_write_u16(packet + 2U, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_TC);
        assert(dns_protocol_inspect_response(packet, question.question_end,
            &question, visitor, &state) == DNS_RESPONSE_SCAN_OK);
        dns_protocol_write_u16(packet + 2U, DNS_PROTOCOL_FLAG_QR);

        const size_t owners[] = {question.question_end, authority, additional};
        for (size_t i = 0; i < sizeof(owners) / sizeof(owners[0]); ++i) {
            const dns_response_scan_result_t expected = filtering && i == 0U
                ? DNS_RESPONSE_SCAN_MALFORMED : DNS_RESPONSE_SCAN_OK;
            const uint16_t rdlen = dns_protocol_read_u16(packet + owners[i] + 10U);
            dns_protocol_write_u16(packet + owners[i] + 10U, UINT16_MAX);
            assert(dns_protocol_inspect_response(packet, len, &question,
                visitor, &state) == expected);
            dns_protocol_write_u16(packet + owners[i] + 10U, rdlen);
            dns_protocol_write_u16(packet + owners[i], (uint16_t)(0xc000U | owners[i]));
            assert(dns_protocol_inspect_response(packet, len, &question,
                visitor, &state) == expected);
            dns_protocol_write_u16(packet + owners[i], 0xc00cU);
        }
        packet[len] = packet[len + 1U] = 0U;
        assert(dns_protocol_inspect_response(packet, len + 2U, &question,
            visitor, &state) == DNS_RESPONSE_SCAN_OK);
        for (unsigned section = 0; section < 3U; ++section) {
            dns_protocol_write_u16(packet + 6U + 2U * section, UINT16_MAX);
            const dns_response_scan_result_t expected = filtering && section == 0U
                ? DNS_RESPONSE_SCAN_MALFORMED : DNS_RESPONSE_SCAN_OK;
            assert(dns_protocol_inspect_response(packet, len, &question,
                visitor, &state) == expected);
            dns_protocol_write_u16(packet + 6U + 2U * section, 1U);
        }
        assert(state.count == 0U);
    }

    // Correlated errors with no Question do not require record inspection.
    memset(packet, 0, sizeof(packet));
    dns_protocol_write_u16(packet + 2U, DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_RCODE_SERVFAIL);
    dns_protocol_write_u16(packet + 8U, 1U);
    assert(dns_protocol_response_question_matches(packet,
        DNS_PROTOCOL_HEADER_SIZE, fp, &question));
    cname_visit_state_t state = {0};
    assert(dns_protocol_inspect_response(packet, DNS_PROTOCOL_HEADER_SIZE,
        &question, record_cname, &state) == DNS_RESPONSE_SCAN_OK);
    assert(state.count == 0U);
}

static void test_cname_rescans_skip_validated_non_cnames(void)
{
    static uint8_t packet[UINT16_MAX];
    size_t len = make_query(packet, sizeof(packet), "n0.example", 1U, 1U);
    const size_t question_end = len;
    size_t previous = DNS_PROTOCOL_HEADER_SIZE + 3U; // Unrelated owner: example.
    for (unsigned i = 0; i < 4000U; ++i) {
        const size_t owner = len;
        len = append_a_answer(packet, sizeof(packet), len);
        dns_protocol_write_u16(packet + owner, (uint16_t)(0xc000U | previous));
        if (i < 20U) { previous = owner; }
    }
    for (unsigned i = 10U; i > 0U; --i) {
        char owner[32], target[32];
        snprintf(owner, sizeof(owner), "n%u.example", i - 1U);
        snprintf(target, sizeof(target), "n%u.example", i);
        len = append_named_cname(packet, sizeof(packet), len, owner, target);
    }
    // Validate the expensive A owners once. Re-decoding them on each of the
    // ten CNAME passes would unnecessarily exhaust the shared response budget.
    cname_visit_state_t state = {0};
    assert(inspect_packet(packet, len, question_end, record_cname, &state)
        == DNS_RESPONSE_SCAN_OK);
    assert(state.count == 10U && strcmp(state.last, "n10.example") == 0);
}

static void test_compression_traversal_limit(void)
{
    static uint8_t pkt[UINT16_MAX];
    const struct {
        unsigned answers;
        bool chained;
        bool cname;
        dns_response_scan_result_t expected;
    } cases[] = {
        // Chains of backward pointers are legal; only the budget for the
        // whole response stops the long ones.
        {4000U, false, false, DNS_RESPONSE_SCAN_OK},
        {300U, true, false, DNS_RESPONSE_SCAN_OK},
        {300U, true, true, DNS_RESPONSE_SCAN_OK},
        {4000U, true, false, DNS_RESPONSE_SCAN_MALFORMED},
    };
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
        size_t len = make_query(pkt, sizeof(pkt), "example.test", 1U, 1U);
        const size_t question_end = len;
        size_t previous = DNS_PROTOCOL_HEADER_SIZE;
        for (unsigned i = 0; i < cases[c].answers; ++i) {
            const size_t owner = len;
            len = append_a_answer(pkt, sizeof(pkt), len);
            if (cases[c].chained) {
                dns_protocol_write_u16(pkt + owner, (uint16_t)(0xc000U | previous));
                if (owner < 0x4000U) {
                    previous = owner;
                }
            }
        }
        if (cases[c].cname) {
            uint8_t target[2];
            dns_protocol_write_u16(target, (uint16_t)(0xc000U | previous));
            len = append_cname_answer(pkt, sizeof(pkt), len, target, sizeof(target));
        }
        cname_visit_state_t state = {.stop_on = "example.test"};
        const dns_response_scan_result_t expected = cases[c].cname &&
            cases[c].expected == DNS_RESPONSE_SCAN_OK
            ? DNS_RESPONSE_SCAN_STOPPED : cases[c].expected;
        assert(inspect_packet(
            pkt, len, question_end, record_cname, &state) == expected);
        if (cases[c].cname && cases[c].expected == DNS_RESPONSE_SCAN_OK) {
            assert(state.count == 1U && strcmp(state.last, "example.test") == 0);
        }
    }
}

static void test_compression_preserves_maximum_length_names(void)
{
    uint8_t pkt[1024], target[255];
    char domain[254];
    // 127 one-byte labels give the maximum 255-byte expanded wire name.
    for (size_t i = 0; i < 127U; ++i) {
        domain[2U * i] = 'a';
        domain[2U * i + 1U] = i == 126U ? '\0' : '.';
    }
    size_t len = make_query(pkt, sizeof(pkt), domain, 1U, 1U);
    const size_t question_end = len;
    const size_t target_len = append_wire_name(target, sizeof(target), 0, domain);
    assert(target_len == 255U);
    len = append_cname_answer(pkt, sizeof(pkt), len, target, target_len);
    const uint8_t compressed[] = {0xc0U, DNS_PROTOCOL_HEADER_SIZE};
    len = append_cname_answer(pkt, sizeof(pkt), len, compressed, sizeof(compressed));
    cname_visit_state_t state = {.stop_on = domain};
    assert(inspect_packet(
        pkt, len, question_end, record_cname, &state) == DNS_RESPONSE_SCAN_STOPPED);
    assert(state.count == 1U && strcmp(state.last, domain) == 0);
}

static void fuzz_protocol_packet(uint8_t *pkt, size_t len)
{
    dns_question_t q;
    size_t question_end = 0;
    if (dns_protocol_parse_question(pkt, len, &q)) {
        question_end = q.question_end;
        dns_edns_t edns;
        (void)dns_protocol_parse_edns_request(pkt, len, question_end, &edns);
    }
    (void)inspect_packet(pkt, len, question_end, NULL, NULL);
    cname_visit_state_t visits = {0};
    (void)inspect_packet(pkt, len, question_end, record_cname, &visits);
    assert(visits.count <= 10U);
}

static void test_sanitizer_fuzz(void)
{
    uint8_t pkt[DNS_PROTOCOL_MAX_UDP_PACKET];
    uint32_t state = UINT32_C(0x13579bdf);

    // Raw packets: primarily exercises header/length rejection paths.
    for (unsigned iteration = 0; iteration < 20000; ++iteration) {
        const size_t len = prng(&state) % sizeof(pkt);
        for (size_t i = 0; i < len; ++i) {
            pkt[i] = (uint8_t)prng(&state);
        }
        fuzz_protocol_packet(pkt, len);
    }

    // Structured random packets force QDCOUNT=1 so QNAME parsing is exercised.
    for (unsigned iteration = 0; iteration < 20000; ++iteration) {
        const size_t len = DNS_PROTOCOL_HEADER_SIZE +
            (prng(&state) % (sizeof(pkt) - DNS_PROTOCOL_HEADER_SIZE));
        for (size_t i = 0; i < len; ++i) {
            pkt[i] = (uint8_t)prng(&state);
        }
        dns_protocol_write_u16(pkt + 4, 1);
        fuzz_protocol_packet(pkt, len);
    }

    // Mutation fuzz starts from a valid Question and perturbs its DNS payload.
    uint8_t base[512];
    const size_t base_len = make_query(
        base, sizeof(base), "a.b.c.example.com", 1, 1);
    for (unsigned iteration = 0; iteration < 20000; ++iteration) {
        memcpy(pkt, base, base_len);
        const unsigned mutations = 1U + (prng(&state) % 4U);
        for (unsigned m = 0; m < mutations; ++m) {
            const size_t at = DNS_PROTOCOL_HEADER_SIZE +
                (prng(&state) % (base_len - DNS_PROTOCOL_HEADER_SIZE));
            pkt[at] ^= (uint8_t)(1U + (prng(&state) & 0xffU));
        }
        dns_protocol_write_u16(pkt + 4, 1);
        const size_t len = (prng(&state) & 7U) == 0U
            ? (prng(&state) % (base_len + 1U))
            : base_len;
        fuzz_protocol_packet(pkt, len);
    }
}

int main(void)
{
    test_parse_and_policy();
    test_edns();
    test_root_question();
    test_fingerprint_correlation();
    test_local_response();
    test_local_ede_wire_format_and_capacity();
    test_cname_inspection();
    test_answer_validation_and_opaque_tail();
    test_cname_rescans_skip_validated_non_cnames();
    test_cname_chain_selection();
    test_cname_chain_limits();
    test_cname_packet_work_budget();
    test_compression_traversal_limit();
    test_compression_preserves_maximum_length_names();
    test_sanitizer_fuzz();

    puts("dns_protocol: ok");
    return 0;
}
