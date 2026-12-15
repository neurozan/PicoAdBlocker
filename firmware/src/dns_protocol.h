#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DNS_PROTOCOL_HEADER_SIZE 12U
#define DNS_PROTOCOL_MAX_UDP_PACKET 4096U
#define DNS_PROTOCOL_MAX_EDNS_UDP_PAYLOAD 1232U
#define DNS_PROTOCOL_MAX_NAME_TEXT 253U
#define DNS_PROTOCOL_CLASS_IN 1U
#define DNS_PROTOCOL_QCLASS_ANY 255U
#define DNS_PROTOCOL_TYPE_CNAME 5U
#define DNS_PROTOCOL_TYPE_SOA 6U
#define DNS_PROTOCOL_TYPE_OPT 41U
#define DNS_PROTOCOL_TYPE_IXFR 251U
#define DNS_PROTOCOL_TYPE_AXFR 252U
#define DNS_PROTOCOL_MIN_UDP_PAYLOAD 512U
// Blocked answers carry an SOA so clients cache the NXDOMAIN (RFC 2308) for
// this many seconds: fewer repeated queries, while a pause or a list update
// still takes effect within a minute.
#define DNS_PROTOCOL_BLOCK_TTL 60U
#define DNS_PROTOCOL_BLOCK_SOA_SIZE 34U

#define DNS_PROTOCOL_FLAG_QR     0x8000U
#define DNS_PROTOCOL_FLAG_OPCODE 0x7800U
#define DNS_PROTOCOL_FLAG_TC     0x0200U
#define DNS_PROTOCOL_FLAG_RD     0x0100U
#define DNS_PROTOCOL_FLAG_RA     0x0080U
#define DNS_PROTOCOL_FLAG_CD     0x0010U
#define DNS_PROTOCOL_RCODE_MASK  0x000fU

#define DNS_PROTOCOL_RCODE_FORMERR  1U
#define DNS_PROTOCOL_RCODE_SERVFAIL 2U
#define DNS_PROTOCOL_RCODE_NXDOMAIN 3U
#define DNS_PROTOCOL_RCODE_NOTIMP   4U
#define DNS_PROTOCOL_RCODE_REFUSED  5U
#define DNS_PROTOCOL_RCODE_BADVERS 16U

typedef struct {
    char domain[DNS_PROTOCOL_MAX_NAME_TEXT + 1U];
    size_t question_end;
    uint16_t qtype;
    uint16_t qclass;
} dns_question_t;

typedef enum {
    DNS_EDNS_NONE = 0,
    DNS_EDNS_V0,
    DNS_EDNS_BAD_VERSION,
    DNS_EDNS_MALFORMED,
    DNS_EDNS_MALFORMED_OPT,
} dns_edns_state_t;

typedef struct {
    dns_edns_state_t state;
    bool dnssec_ok;
} dns_edns_t;

typedef bool (*dns_protocol_cname_visitor_t)(const char *target, void *ctx);

typedef enum {
    DNS_RESPONSE_SCAN_OK = 0,
    DNS_RESPONSE_SCAN_STOPPED,
    DNS_RESPONSE_SCAN_MALFORMED,
} dns_response_scan_result_t;

uint16_t dns_protocol_read_u16(const uint8_t *p);
void dns_protocol_write_u16(uint8_t *p, uint16_t value);

bool dns_protocol_parse_question(const uint8_t *packet, size_t len,
                                 dns_question_t *question);
uint64_t dns_protocol_question_fingerprint(const dns_question_t *question);

dns_edns_state_t dns_protocol_parse_edns_request(
    const uint8_t *packet, size_t len, size_t question_end,
    dns_edns_t *edns);
// Clamps the UDP payload size of the OPT that follows the Question of a
// request parse_edns_request found to be DNS_EDNS_V0.
void dns_protocol_clamp_edns_udp_payload(uint8_t *packet, size_t question_end);

// Build a local DNS response in-place. The original Question is preserved only
// when question_end identifies a validated sole Question. For validated EDNS,
// BADVERS, or a malformed OPT payload, a minimal response OPT is appended so
// extended RCODE/DO semantics remain explicit without parsing arbitrary RRs.
// Local NXDOMAIN blocks carry an SOA in Authority (negative caching for
// DNS_PROTOCOL_BLOCK_TTL seconds) and, with valid EDNS0, EDE 15 (Blocked).
size_t dns_protocol_make_local_response(uint8_t *packet,
                                        size_t packet_capacity,
                                        size_t request_len,
                                        size_t question_end,
                                        uint16_t rcode,
                                        const dns_edns_t *edns);

// Validate the Question section of an upstream response against a stored
// fingerprint and return the parsed Question for subsequent inspection.
// Error responses with QDCOUNT=0 are
// accepted because some resolvers legitimately omit the Question section in
// error replies; question->question_end is then zero.
bool dns_protocol_response_question_matches(const uint8_t *packet, size_t len,
                                             uint64_t expected_fingerprint,
                                             dns_question_t *question);

// Inspect a response after Question correlation. A NULL visitor, errors,
// non-IN and TC=1 replies skip record decoding. Otherwise validate Answer
// framing, then follow CNAMEs reachable from the supplied Question (ten links
// for every query type), regardless of Answer order. Authority,
// Additional and trailing bytes remain opaque. Name decoding shares one
// packet budget; non-hostname-style CNAMEs are not filtered.
dns_response_scan_result_t dns_protocol_inspect_response(
    const uint8_t *packet, size_t len, const dns_question_t *question,
    dns_protocol_cname_visitor_t visitor, void *ctx);
