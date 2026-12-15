// Pure DNS protocol code on arbitrary bytes: Question/EDNS parsing, local
// responses and response inspection. ASan/UBSan catch out-of-bounds access;
// the assertions check the documented invariants.
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "dns_protocol.h"

static bool visitor(const char *t, void *ctx)
{
    (void)ctx;
    const size_t n = strlen(t);
    assert(n > 0 && n <= DNS_PROTOCOL_MAX_NAME_TEXT);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = (unsigned char)t[i];
        assert(c > 0x20 && c < 0x7f && !(c >= 'A' && c <= 'Z'));
        if (c == '.') { assert(i > 0 && i + 1 < n && t[i + 1] != '.'); }
    }
    return (n & 1U) != 0U; // Stop on some names to exercise both outcomes.
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 70000) { return 0; }
    uint8_t *pkt = malloc(size + 1);
    memcpy(pkt, data, size);

    dns_question_t q;
    if (dns_protocol_parse_question(pkt, size, &q)) {
        assert(q.question_end >= DNS_PROTOCOL_HEADER_SIZE + 5 && q.question_end <= size);
        assert(strlen(q.domain) <= DNS_PROTOCOL_MAX_NAME_TEXT); // The root is "".
        const uint64_t fp = dns_protocol_question_fingerprint(&q);

        dns_edns_t edns;
        const dns_edns_state_t st = dns_protocol_parse_edns_request(pkt, size, q.question_end, &edns);
        assert(st == edns.state);
        if (st == DNS_EDNS_V0) {
            dns_protocol_clamp_edns_udp_payload(pkt, q.question_end);
            const uint16_t p = dns_protocol_read_u16(pkt + q.question_end + 3);
            assert(p >= 512 && p <= DNS_PROTOCOL_MAX_EDNS_UDP_PAYLOAD);
        }

        // The same bytes seen as a response must match their own fingerprint.
        uint8_t *resp = malloc(size);
        memcpy(resp, data, size);
        dns_protocol_write_u16(resp + 2, (uint16_t)(dns_protocol_read_u16(resp + 2) | DNS_PROTOCOL_FLAG_QR));
        dns_question_t rq;
        if (dns_protocol_response_question_matches(resp, size, fp, &rq)) {
            assert(rq.question_end == q.question_end);
            (void)dns_protocol_inspect_response(resp, size, &rq, visitor, NULL);
        }
        free(resp);

        // Local response with every rcode and exactly the capacity it needs.
        for (uint16_t rcode = 0; rcode <= 16; ++rcode) {
            uint8_t *out = malloc(size + 17);
            memcpy(out, data, size);
            const size_t n = dns_protocol_make_local_response(out, size + 17, size, q.question_end, rcode, &edns);
            if (n) {
                assert(n <= size + 17);
                assert(dns_protocol_read_u16(out) == dns_protocol_read_u16(data));
                assert((dns_protocol_read_u16(out + 2) & DNS_PROTOCOL_FLAG_QR) != 0);
                dns_question_t q2;
                assert(dns_protocol_parse_question(out, n, &q2)); // Question survives.
                assert(dns_protocol_question_fingerprint(&q2) == fp);
            }
            free(out);
        }
    }

    // Arbitrary bytes as a response: inspection never mutates the packet and,
    // without a visitor (protection off / no list), never rejects it.
    if (size >= DNS_PROTOCOL_HEADER_SIZE) {
        memcpy(pkt, data, size); // Undo the EDNS clamp applied above.
        // As the firmware does: inspect only a reply whose Question matches.
        dns_question_t rq;
        dns_question_t own;
        const uint64_t fp = dns_protocol_parse_question(pkt, size, &own)
            ? dns_protocol_question_fingerprint(&own) : 0;
        if (dns_protocol_response_question_matches(pkt, size, fp, &rq)) {
            (void)dns_protocol_inspect_response(pkt, size, &rq, visitor, NULL);
            assert(dns_protocol_inspect_response(pkt, size, &rq, NULL, NULL) == DNS_RESPONSE_SCAN_OK);
        }
        assert(memcmp(pkt, data, size) == 0);
    }
    free(pkt);
    return 0;
}
