#include "dns_protocol.h"

#include <string.h>

#include "hash64.h"

#define DNS_PROTOCOL_EDNS_OPT_SIZE 11U
#define DNS_CNAME_MAX_HOPS 10U
#define DNS_RESPONSE_DECODE_BUDGET 262144U

uint16_t dns_protocol_read_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

void dns_protocol_write_u16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void write_u32(uint8_t *p, uint32_t value)
{
    dns_protocol_write_u16(p, (uint16_t)(value >> 16));
    dns_protocol_write_u16(p + 2, (uint16_t)value);
}

bool dns_protocol_parse_question(const uint8_t *packet, size_t len,
                                 dns_question_t *question)
{
    if (!packet || !question || len < DNS_PROTOCOL_HEADER_SIZE ||
        dns_protocol_read_u16(packet + 4) != 1) {
        return false;
    }

    size_t pos = DNS_PROTOCOL_HEADER_SIZE;
    size_t out = 0;
    bool terminated = false;

    while (pos < len) {
        const uint8_t label_len = packet[pos++];
        if (label_len == 0) {
            terminated = true;
            break;
        }

        // With one Question starting at offset 12 there is no prior name a
        // valid compression pointer can reference. Extended/compressed labels
        // are deliberately outside this appliance's forwarding contract.
        if ((label_len & 0xc0U) != 0 ||
            pos + label_len > len) {
            return false;
        }

        const size_t separator = out != 0 ? 1U : 0U;
        if (out + separator + label_len > DNS_PROTOCOL_MAX_NAME_TEXT) {
            return false;
        }
        if (separator != 0) {
            question->domain[out++] = '.';
        }

        for (uint8_t i = 0; i < label_len; ++i) {
            uint8_t c = packet[pos++];
            // This appliance filters hostname-style DNS names only. Embedded
            // NUL/dot bytes are ambiguous in the normalized C-string form.
            if (c <= 0x20 || c >= 0x7f || c == '.') {
                return false;
            }
            if (c >= 'A' && c <= 'Z') {
                c = (uint8_t)(c - 'A' + 'a');
            }
            question->domain[out++] = (char)c;
        }
    }

    // The root has no text labels: its QNAME is just the zero terminator.
    if (!terminated || pos + 4 > len) {
        return false;
    }

    question->domain[out] = '\0';
    question->qtype = dns_protocol_read_u16(packet + pos);
    question->qclass = dns_protocol_read_u16(packet + pos + 2);
    question->question_end = pos + 4;
    return true;
}

uint64_t dns_protocol_question_fingerprint(const dns_question_t *question)
{
    if (!question) {
        return 0;
    }

    // FNV-1a over the name, then type and class: only for matching a reply
    // to its query, so the direction and the finalizer do not matter here.
    uint64_t h = HASH64_OFFSET;
    for (const char *p = question->domain; *p; ++p) {
        h = hash64_step(h, (uint8_t)*p);
    }
    const uint8_t suffix[4] = {
        (uint8_t)(question->qtype >> 8), (uint8_t)question->qtype,
        (uint8_t)(question->qclass >> 8), (uint8_t)question->qclass,
    };
    for (size_t i = 0; i < sizeof suffix; ++i) {
        h = hash64_step(h, suffix[i]);
    }
    return h;
}

static bool edns_options_well_formed(const uint8_t *options, size_t len)
{
    while (len != 0) {
        if (len < 4U) {
            return false;
        }
        const size_t option_len = dns_protocol_read_u16(options + 2);
        if (option_len > len - 4U) {
            return false;
        }
        options += 4U + option_len;
        len -= 4U + option_len;
    }
    return true;
}

dns_edns_state_t dns_protocol_parse_edns_request(
    const uint8_t *packet, size_t len, size_t question_end,
    dns_edns_t *edns)
{
    if (!packet || !edns || len < DNS_PROTOCOL_HEADER_SIZE ||
        question_end < DNS_PROTOCOL_HEADER_SIZE || question_end > len) {
        return DNS_EDNS_MALFORMED;
    }

    *edns = (dns_edns_t) {
        .state = DNS_EDNS_NONE,
    };

    // Supported client shape: one Question, no Answer/Authority, and zero or
    // one Additional RR. If present, the sole Additional must be a root-owned
    // OPT that consumes the remainder of the DNS message.
    if (dns_protocol_read_u16(packet + 6) != 0 ||
        dns_protocol_read_u16(packet + 8) != 0) {
        edns->state = DNS_EDNS_MALFORMED;
        return edns->state;
    }

    const uint16_t arcount = dns_protocol_read_u16(packet + 10);
    if (arcount == 0) {
        edns->state = question_end == len ? DNS_EDNS_NONE
                                          : DNS_EDNS_MALFORMED;
        return edns->state;
    }
    if (arcount != 1 || len - question_end < 3U) {
        edns->state = DNS_EDNS_MALFORMED;
        return edns->state;
    }

    const uint8_t *opt = packet + question_end;
    if (opt[0] != 0 || dns_protocol_read_u16(opt + 1) != DNS_PROTOCOL_TYPE_OPT) {
        edns->state = DNS_EDNS_MALFORMED;
        return edns->state;
    }
    if (len - question_end < DNS_PROTOCOL_EDNS_OPT_SIZE) {
        edns->state = DNS_EDNS_MALFORMED_OPT;
        return edns->state;
    }

    edns->dnssec_ok = (opt[7] & 0x80U) != 0;

    const size_t rdlen = dns_protocol_read_u16(opt + 9);
    if (rdlen != len - question_end - DNS_PROTOCOL_EDNS_OPT_SIZE ||
        !edns_options_well_formed(opt + DNS_PROTOCOL_EDNS_OPT_SIZE, rdlen)) {
        edns->state = DNS_EDNS_MALFORMED_OPT;
        return edns->state;
    }

    edns->state = opt[6] == 0 ? DNS_EDNS_V0 : DNS_EDNS_BAD_VERSION;
    return edns->state;
}

void dns_protocol_clamp_edns_udp_payload(uint8_t *packet, size_t len,
                                         size_t question_end,
                                         const dns_edns_t *edns)
{
    if (!packet || !edns || edns->state != DNS_EDNS_V0 ||
        question_end + DNS_PROTOCOL_EDNS_OPT_SIZE > len) {
        return;
    }

    uint16_t payload = dns_protocol_read_u16(packet + question_end + 3U);
    if (payload < DNS_PROTOCOL_MIN_UDP_PAYLOAD) {
        payload = DNS_PROTOCOL_MIN_UDP_PAYLOAD;
    } else if (payload > DNS_PROTOCOL_MAX_EDNS_UDP_PAYLOAD) {
        payload = DNS_PROTOCOL_MAX_EDNS_UDP_PAYLOAD;
    }
    dns_protocol_write_u16(packet + question_end + 3U, payload);
}

size_t dns_protocol_make_local_response(uint8_t *packet,
                                        size_t packet_capacity,
                                        size_t request_len,
                                        size_t question_end,
                                        uint16_t rcode,
                                        const dns_edns_t *edns)
{
    if (!packet || request_len < DNS_PROTOCOL_HEADER_SIZE ||
        request_len > packet_capacity) {
        return 0;
    }

    const bool include_question =
        question_end >= DNS_PROTOCOL_HEADER_SIZE && question_end <= request_len;
    const size_t base_len = include_question ? question_end
                                             : DNS_PROTOCOL_HEADER_SIZE;
    const bool include_edns = include_question && edns &&
        (edns->state == DNS_EDNS_V0 ||
         edns->state == DNS_EDNS_BAD_VERSION ||
         edns->state == DNS_EDNS_MALFORMED_OPT);
    const size_t ede_len = include_edns && edns->state == DNS_EDNS_V0 &&
        rcode == DNS_PROTOCOL_RCODE_NXDOMAIN ? 6U : 0U;
    const size_t soa_len = include_question &&
        rcode == DNS_PROTOCOL_RCODE_NXDOMAIN ? DNS_PROTOCOL_BLOCK_SOA_SIZE : 0U;
    const size_t response_len = base_len + soa_len +
        (include_edns ? DNS_PROTOCOL_EDNS_OPT_SIZE : 0U) + ede_len;
    if (response_len > packet_capacity) {
        return 0;
    }

    const uint16_t request_flags = dns_protocol_read_u16(packet + 2);
    const uint16_t response_flags =
        DNS_PROTOCOL_FLAG_QR |
        (request_flags & DNS_PROTOCOL_FLAG_OPCODE) |
        (request_flags & DNS_PROTOCOL_FLAG_RD) |
        (request_flags & DNS_PROTOCOL_FLAG_CD) |
        DNS_PROTOCOL_FLAG_RA |
        (rcode & DNS_PROTOCOL_RCODE_MASK);

    dns_protocol_write_u16(packet + 2, response_flags);
    dns_protocol_write_u16(packet + 4, include_question ? 1U : 0U);
    dns_protocol_write_u16(packet + 6, 0);  // ANCOUNT
    dns_protocol_write_u16(packet + 8, soa_len != 0U ? 1U : 0U); // NSCOUNT
    dns_protocol_write_u16(packet + 10, include_edns ? 1U : 0U);

    if (soa_len != 0U) {
        // Synthetic SOA owned by the blocked name (a pointer to the Question):
        // root MNAME/RNAME and the same short TTL and negative-cache minimum.
        uint8_t *soa = packet + base_len;
        memset(soa, 0, DNS_PROTOCOL_BLOCK_SOA_SIZE);
        dns_protocol_write_u16(soa, 0xc000U | DNS_PROTOCOL_HEADER_SIZE);
        dns_protocol_write_u16(soa + 2, DNS_PROTOCOL_TYPE_SOA);
        dns_protocol_write_u16(soa + 4, DNS_PROTOCOL_CLASS_IN);
        write_u32(soa + 6, DNS_PROTOCOL_BLOCK_TTL);
        dns_protocol_write_u16(soa + 10, 22U); // RDLENGTH
        // soa[12] and soa[13] stay zero: root MNAME and RNAME.
        write_u32(soa + 14, 1U);                      // SERIAL
        write_u32(soa + 18, 3600U);                   // REFRESH
        write_u32(soa + 22, 600U);                    // RETRY
        write_u32(soa + 26, 604800U);                 // EXPIRE
        write_u32(soa + 30, DNS_PROTOCOL_BLOCK_TTL);  // MINIMUM
    }

    if (include_edns) {
        uint8_t *opt = packet + base_len + soa_len;
        memset(opt, 0, DNS_PROTOCOL_EDNS_OPT_SIZE);
        dns_protocol_write_u16(opt + 1, DNS_PROTOCOL_TYPE_OPT);
        dns_protocol_write_u16(opt + 3, DNS_PROTOCOL_MAX_EDNS_UDP_PAYLOAD);
        opt[5] = (uint8_t)(rcode >> 4); // Extended RCODE; EDNS response v0.
        if (edns->dnssec_ok) {
            opt[7] = 0x80U; // Preserve DO in the minimal response OPT.
        }
        if (ede_len != 0U) {
            dns_protocol_write_u16(opt + 9, (uint16_t)ede_len);
            uint8_t *ede = opt + DNS_PROTOCOL_EDNS_OPT_SIZE;
            dns_protocol_write_u16(ede, 15U);     // EDNS option: EDE.
            dns_protocol_write_u16(ede + 2, 2U);  // INFO-CODE only, no text.
            dns_protocol_write_u16(ede + 4, 15U); // Blocked (RFC 8914).
        }
    }

    return response_len;
}


typedef enum {
    DNS_NAME_MALFORMED = 0,
    DNS_NAME_HOSTNAME,
    DNS_NAME_UNINSPECTABLE,
} dns_name_result_t;

static dns_name_result_t decode_compressed_name(
    const uint8_t *packet, size_t len, size_t start,
    char *out, size_t out_capacity, size_t *wire_end, size_t *budget)
{
    if (!packet || start >= len || !wire_end ||
        (out && out_capacity < DNS_PROTOCOL_MAX_NAME_TEXT + 1U)) {
        return DNS_NAME_MALFORMED;
    }

    size_t pos = start;
    size_t text_len = 0;
    size_t steps = 0;
    bool jumped = false;
    bool inspectable = true;

    *wire_end = 0;

    for (;;) {
        // Bound work per name, including repeated compression-pointer hops.
        // This defensive limit is independent of the DNS packet size.
        if (++steps > 256U || pos >= len || *budget == 0U) {
            return DNS_NAME_MALFORMED;
        }
        --*budget;

        const size_t label_offset = pos;
        const uint8_t label_len = packet[pos++];
        if (label_len == 0U) {
            if (!jumped) {
                *wire_end = pos;
            }
            if (out) {
                out[text_len] = '\0';
            }
            return inspectable ? DNS_NAME_HOSTNAME : DNS_NAME_UNINSPECTABLE;
        }

        if ((label_len & 0xc0U) == 0xc0U) {
            if (pos >= len) {
                return DNS_NAME_MALFORMED;
            }
            const size_t pointer =
                ((size_t)(label_len & 0x3fU) << 8) | packet[pos++];
            // RFC 1035 compression pointers refer to a prior occurrence.
            // Reject forward/self pointers even when the offset is in bounds.
            if (pointer >= label_offset) {
                return DNS_NAME_MALFORMED;
            }
            if (!jumped) {
                *wire_end = pos;
            }
            jumped = true;
            pos = pointer;
            continue;
        }

        if ((label_len & 0xc0U) != 0U ||
            pos + label_len > len) {
            return DNS_NAME_MALFORMED;
        }

        const size_t separator = text_len != 0U ? 1U : 0U;
        if (text_len + separator + label_len > DNS_PROTOCOL_MAX_NAME_TEXT) {
            return DNS_NAME_MALFORMED;
        }
        if (separator != 0U && out) {
            out[text_len] = '.';
        }
        text_len += separator;

        for (uint8_t i = 0; i < label_len; ++i) {
            uint8_t c = packet[pos++];
            if (c <= 0x20U || c >= 0x7fU || c == '.') {
                inspectable = false;
            }
            if (c >= 'A' && c <= 'Z') {
                c = (uint8_t)(c - 'A' + 'a');
            }
            if (out) {
                out[text_len] = (char)c;
            }
            ++text_len;
        }
    }
}

// Validate Answer framing once before CNAME rescans. Other sections stay opaque.
// Unknown RDATA is skipped by RDLENGTH; only IN CNAME names need parsing.
static bool validate_answer_records(const uint8_t *packet, size_t len,
                                    size_t question_end, size_t *budget)
{
    size_t pos = question_end;
    const uint16_t count = dns_protocol_read_u16(packet + 6U);
    for (uint16_t record = 0; record < count; ++record) {
        size_t owner_end = 0;
        if (decode_compressed_name(packet, len, pos, NULL, 0,
                &owner_end, budget) == DNS_NAME_MALFORMED ||
            len - owner_end < 10U) {
            return false;
        }
        const uint16_t type = dns_protocol_read_u16(packet + owner_end);
        const uint16_t rr_class = dns_protocol_read_u16(packet + owner_end + 2U);
        const size_t rdlen = dns_protocol_read_u16(packet + owner_end + 8U);
        const size_t rdata = owner_end + 10U;
        if (rdlen > len - rdata) {
            return false;
        }
        pos = rdata + rdlen;
        if (type == DNS_PROTOCOL_TYPE_CNAME && rr_class == DNS_PROTOCOL_CLASS_IN) {
            size_t target_end = 0;
            if (decode_compressed_name(packet, len, rdata, NULL, 0,
                    &target_end, budget) == DNS_NAME_MALFORMED ||
                target_end != pos) {
                return false;
            }
        }
    }
    return true;
}

// The immutable Answer section was validated above. Locate a name's wire
// end without following compression pointers again during CNAME rescans.
static size_t skip_validated_name(const uint8_t *packet, size_t pos)
{
    for (;;) {
        const uint8_t label_len = packet[pos++];
        if (label_len == 0U) {
            return pos;
        }
        if ((label_len & 0xc0U) == 0xc0U) {
            return pos + 1U;
        }
        pos += label_len;
    }
}

dns_response_scan_result_t dns_protocol_inspect_response(
    const uint8_t *packet, size_t len, const dns_question_t *question,
    dns_protocol_cname_visitor_t visitor, void *ctx)
{
    if (!packet || !question || len < DNS_PROTOCOL_HEADER_SIZE ||
        question->question_end > len) {
        return DNS_RESPONSE_SCAN_MALFORMED;
    }
    const uint16_t flags = dns_protocol_read_u16(packet + 2U);
    // Preserve the existing correlated TC=1 passthrough contract. Such a
    // response can be incomplete; the client retrieves it again over TCP.
    if ((flags & DNS_PROTOCOL_FLAG_TC) != 0U) {
        return DNS_RESPONSE_SCAN_OK;
    }
    if (!visitor || question->question_end == 0U ||
        question->qclass != DNS_PROTOCOL_CLASS_IN ||
        (flags & DNS_PROTOCOL_RCODE_MASK) != 0U) {
        return DNS_RESPONSE_SCAN_OK;
    }
    size_t budget = DNS_RESPONSE_DECODE_BUDGET;
    if (!validate_answer_records(packet, len, question->question_end, &budget)) {
        return DNS_RESPONSE_SCAN_MALFORMED;
    }

    char current[DNS_PROTOCOL_MAX_NAME_TEXT + 1U];
    strcpy(current, question->domain);
    const uint16_t ancount = dns_protocol_read_u16(packet + 6U);
    // Answer records need not be in chain order. Framing is already known;
    // only candidate IN CNAME owners and their matching targets are decoded.
    for (unsigned hop = 0; hop <= DNS_CNAME_MAX_HOPS; ++hop) {
        size_t pos = question->question_end;
        uint16_t answer = 0;
        for (; answer < ancount; ++answer) {
            const size_t owner_start = pos;
            const size_t owner_end = skip_validated_name(packet, pos);
            const uint16_t type = dns_protocol_read_u16(packet + owner_end);
            const uint16_t rr_class = dns_protocol_read_u16(packet + owner_end + 2U);
            const size_t rdata = owner_end + 10U;
            pos = rdata + dns_protocol_read_u16(packet + owner_end + 8U);
            if (type != DNS_PROTOCOL_TYPE_CNAME ||
                rr_class != DNS_PROTOCOL_CLASS_IN) {
                continue;
            }
            char name[DNS_PROTOCOL_MAX_NAME_TEXT + 1U];
            size_t name_end = 0;
            const dns_name_result_t owner_result = decode_compressed_name(
                packet, len, owner_start, name, sizeof(name), &name_end, &budget);
            if (owner_result == DNS_NAME_MALFORMED) {
                return DNS_RESPONSE_SCAN_MALFORMED;
            }
            if (owner_result != DNS_NAME_HOSTNAME || strcmp(name, current) != 0) {
                continue;
            }
            const dns_name_result_t target_result = decode_compressed_name(
                packet, len, rdata, name, sizeof(name), &name_end, &budget);
            if (target_result == DNS_NAME_MALFORMED) {
                return DNS_RESPONSE_SCAN_MALFORMED;
            }
            if (target_result != DNS_NAME_HOSTNAME || name[0] == '\0') {
                return DNS_RESPONSE_SCAN_OK;
            }
            if (hop == DNS_CNAME_MAX_HOPS) {
                return DNS_RESPONSE_SCAN_MALFORMED;
            }
            if (!visitor(name, ctx)) {
                return DNS_RESPONSE_SCAN_STOPPED;
            }
            strcpy(current, name);
            break; // Restart at the beginning for this target's next link.
        }
        if (answer == ancount) {
            return DNS_RESPONSE_SCAN_OK;
        }
    }
    return DNS_RESPONSE_SCAN_MALFORMED;
}

bool dns_protocol_response_question_matches(const uint8_t *packet, size_t len,
                                             uint64_t expected_fingerprint,
                                             dns_question_t *question)
{
    if (!packet || !question || len < DNS_PROTOCOL_HEADER_SIZE) {
        return false;
    }

    *question = (dns_question_t) {0};

    const uint16_t flags = dns_protocol_read_u16(packet + 2);
    const uint16_t qdcount = dns_protocol_read_u16(packet + 4);
    const uint8_t rcode = (uint8_t)(flags & DNS_PROTOCOL_RCODE_MASK);

    if (qdcount == 0 && rcode != 0) {
        return true;
    }
    if (qdcount != 1) {
        return false;
    }

    if (!dns_protocol_parse_question(packet, len, question) ||
        dns_protocol_question_fingerprint(question) != expected_fingerprint) {
        question->question_end = 0U;
        return false;
    }
    return true;
}
