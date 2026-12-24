#include "dns_engine.h"

#include <stdio.h>
#include <string.h>

#include "config.h"
#include "list_lookup.h"

#define META_FILTER_CNAME 0x01u
#define META_EDNS_V0 0x02u
#define META_EDNS_DO 0x04u

static const uint8_t *s_list; // NULL: no list yet
static uint32_t s_pause_until; // uptime second; filtering resumes then
static dns_stats_t s_stats;
static dns_blocked_t s_recent[DNS_RECENT_COUNT]; // newest first
static size_t s_recent_count;

void dns_engine_set_list(const uint8_t *copy)
{
    s_list = copy;
}

static bool listed(const char *domain)
{
    return s_list &&
           list_contains_domain_or_parent(s_list, domain, strlen(domain));
}

// `domain` is `zone` or a name under it.
static bool in_zone(const char *domain, const char *zone)
{
    const size_t n = strlen(domain), z = strlen(zone);
    return n >= z && strcmp(domain + n - z, zone) == 0 &&
           (n == z || domain[n - z - 1u] == '.');
}

// Names of the home network: without a dot, under LOCAL_DOMAINS, or the
// reverse name of an address that is not public (RFC 6303).
static bool is_local_name(const char *domain)
{
    static const char *const domains[] = {LOCAL_DOMAINS};
    static const char *const reverse[] = {
        "10.in-addr.arpa", "127.in-addr.arpa", "254.169.in-addr.arpa",
        "168.192.in-addr.arpa", "16.172.in-addr.arpa", "17.172.in-addr.arpa",
        "18.172.in-addr.arpa", "19.172.in-addr.arpa", "20.172.in-addr.arpa",
        "21.172.in-addr.arpa", "22.172.in-addr.arpa", "23.172.in-addr.arpa",
        "24.172.in-addr.arpa", "25.172.in-addr.arpa", "26.172.in-addr.arpa",
        "27.172.in-addr.arpa", "28.172.in-addr.arpa", "29.172.in-addr.arpa",
        "30.172.in-addr.arpa", "31.172.in-addr.arpa",
        "c.f.ip6.arpa", "d.f.ip6.arpa", // fc00::/7, unique local
        "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
        "0.in-addr.arpa", "255.255.255.255.in-addr.arpa",
        // ::1 and ::
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
    };
    if (domain[0] != '\0' && !strchr(domain, '.')) {
        return true;
    }
    for (size_t i = 0; i < sizeof domains / sizeof domains[0]; ++i) {
        if (in_zone(domain, domains[i])) {
            return true;
        }
    }
    for (size_t i = 0; in_zone(domain, "arpa") &&
                       i < sizeof reverse / sizeof reverse[0]; ++i) {
        if (in_zone(domain, reverse[i])) {
            return true;
        }
    }
    return false;
}

// `cname`: the listed CNAME target behind a block, or "" for a direct one.
static void note_blocked(const char *domain, const char *cname,
                         uint32_t now_s)
{
    size_t i = 0;
    while (i < s_recent_count && strcmp(s_recent[i].domain, domain) != 0) {
        ++i;
    }
    dns_blocked_t entry = {0};
    if (i < s_recent_count) {
        entry = s_recent[i];
    } else {
        snprintf(entry.domain, sizeof entry.domain, "%s", domain);
        if (s_recent_count < DNS_RECENT_COUNT) {
            ++s_recent_count;
        } else {
            --i; // the oldest gives way
        }
    }
    ++entry.hits;
    entry.last_seen_s = now_s;
    snprintf(entry.cname, sizeof entry.cname, "%s", cname);
    memmove(&s_recent[1], &s_recent[0], i * sizeof s_recent[0]);
    s_recent[0] = entry;
}

const dns_blocked_t *dns_engine_recent(size_t i)
{
    return i < s_recent_count ? &s_recent[i] : NULL;
}

uint32_t dns_engine_pause_left(uint32_t now_s)
{
    return now_s < s_pause_until ? s_pause_until - now_s : 0;
}

void dns_engine_pause(uint32_t seconds, uint32_t now_s)
{
    s_pause_until = now_s + seconds;
}

dns_action_t dns_engine_plan(uint8_t *packet, size_t len, bool tcp,
                             uint32_t now_s, dns_plan_t *plan)
{
    memset(plan, 0, sizeof *plan);
    if (len < DNS_PROTOCOL_HEADER_SIZE) {
        return DNS_DROP;
    }
    const uint16_t flags = dns_protocol_read_u16(packet + 2);
    if (flags & DNS_PROTOCOL_FLAG_QR) {
        return DNS_DROP;
    }

    ++s_stats.queries;
    plan->original_id = dns_protocol_read_u16(packet);
    plan->original_flags = flags;

    if (flags & DNS_PROTOCOL_FLAG_OPCODE) {
        plan->rcode = DNS_PROTOCOL_RCODE_NOTIMP;
        return DNS_LOCAL;
    }
    const uint16_t qdcount = dns_protocol_read_u16(packet + 4);
    if (qdcount != 1u) {
        plan->rcode = qdcount == 0u ? DNS_PROTOCOL_RCODE_REFUSED
                                    : DNS_PROTOCOL_RCODE_FORMERR;
        return DNS_LOCAL;
    }

    dns_question_t question;
    if (!dns_protocol_parse_question(packet, len, &question)) {
        plan->rcode = DNS_PROTOCOL_RCODE_FORMERR;
        return DNS_LOCAL;
    }
    plan->question_end = question.question_end;

    // Zone transfers are outside a stub resolver's job. Checked before
    // EDNS: IXFR legitimately carries an SOA in the Authority section.
    if (question.qtype == DNS_PROTOCOL_TYPE_IXFR ||
        question.qtype == DNS_PROTOCOL_TYPE_AXFR) {
        plan->rcode = DNS_PROTOCOL_RCODE_REFUSED;
        return DNS_LOCAL;
    }

    const dns_edns_state_t edns = dns_protocol_parse_edns_request(
        packet, len, question.question_end, &plan->edns);
    if (edns == DNS_EDNS_MALFORMED || edns == DNS_EDNS_MALFORMED_OPT) {
        plan->rcode = DNS_PROTOCOL_RCODE_FORMERR;
        return DNS_LOCAL;
    }
    if (edns == DNS_EDNS_BAD_VERSION) {
        plan->rcode = DNS_PROTOCOL_RCODE_BADVERS;
        return DNS_LOCAL;
    }
    // After EDNS, so a valid request OPT is reflected in the refusal.
    if (question.qclass == DNS_PROTOCOL_QCLASS_ANY) {
        plan->rcode = DNS_PROTOCOL_RCODE_REFUSED;
        return DNS_LOCAL;
    }
    plan->udp_limit = tcp ? UINT16_MAX : DNS_PROTOCOL_MIN_UDP_PAYLOAD;
    if (!tcp && edns == DNS_EDNS_V0) {
        dns_protocol_clamp_edns_udp_payload(packet, question.question_end);
        // The OPT's CLASS: after its root name and its type.
        const uint16_t size =
            dns_protocol_read_u16(packet + question.question_end + 3u);
        if (size > plan->udp_limit) {
            plan->udp_limit = size;
        }
    }

    // No designated encrypted resolver here: the special zone gets no
    // records (RFC 9462), so clients do not move to one past the filter.
    if (question.qclass == DNS_PROTOCOL_CLASS_IN &&
        in_zone(question.domain, "resolver.arpa")) {
        return DNS_LOCAL;
    }

    const bool filter = dns_engine_pause_left(now_s) == 0 &&
                        question.qclass == DNS_PROTOCOL_CLASS_IN;
    if (filter && listed(question.domain)) {
        plan->rcode = DNS_PROTOCOL_RCODE_NXDOMAIN;
        note_blocked(question.domain, "", now_s);
        return DNS_LOCAL;
    }

    plan->fingerprint = dns_protocol_question_fingerprint(&question);
    plan->filter_cname = filter;
    plan->local_name = is_local_name(question.domain);
    return DNS_FORWARD;
}

size_t dns_engine_local_reply(uint8_t *packet, size_t cap, size_t len,
                              const dns_plan_t *plan)
{
    const size_t out = dns_protocol_make_local_response(
        packet, cap, len, plan->question_end, plan->rcode, &plan->edns);
    if (out == 0) {
        ++s_stats.errors;
    } else if (plan->rcode == DNS_PROTOCOL_RCODE_NXDOMAIN) {
        ++s_stats.blocked;
    }
    return out;
}

dns_forwarded_t dns_engine_forwarded(const dns_plan_t *plan,
                                     const uint8_t *packet,
                                     uint16_t upstream_id)
{
    uint8_t meta = 0;
    if (plan->filter_cname) {
        meta |= META_FILTER_CNAME;
    }
    if (plan->edns.state == DNS_EDNS_V0) {
        meta |= META_EDNS_V0;
        if (plan->edns.dnssec_ok) {
            meta |= META_EDNS_DO;
        }
    }
    dns_forwarded_t f = {
        .meta = meta,
        .upstream_id = upstream_id,
        .original_id = plan->original_id,
        .original_flags = plan->original_flags,
        .fingerprint = plan->fingerprint,
        .udp_limit = plan->udp_limit,
    };
    // A parsed Question: at most a 255-byte name plus type and class.
    f.question_len = (uint16_t)(plan->question_end - DNS_PROTOCOL_HEADER_SIZE);
    memcpy(f.question, packet + DNS_PROTOCOL_HEADER_SIZE, f.question_len);
    return f;
}

// Remembers, in `ctx`, the target that stopped the chain.
static bool cname_allowed(const char *target, void *ctx)
{
    if (!listed(target)) {
        return true;
    }
    snprintf(ctx, DNS_PROTOCOL_MAX_NAME_TEXT + 1u, "%s", target);
    return false;
}

dns_reply_t dns_engine_reply(uint8_t *packet, size_t cap, size_t len,
                             const dns_forwarded_t *query, bool truncated,
                             uint32_t now_s, size_t *out_len)
{
    if (len < DNS_PROTOCOL_HEADER_SIZE) {
        return DNS_REPLY_REJECTED;
    }
    const uint16_t flags = dns_protocol_read_u16(packet + 2);
    if ((flags & (DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_OPCODE)) !=
            DNS_PROTOCOL_FLAG_QR ||
        dns_protocol_read_u16(packet) != query->upstream_id) {
        return DNS_REPLY_REJECTED;
    }
    dns_question_t question;
    if (!dns_protocol_response_question_matches(packet, len,
                                                query->fingerprint,
                                                &question)) {
        return DNS_REPLY_REJECTED;
    }
    // A reply cut short, here (too big for the buffer or for the client) or
    // by the upstream (TC), is never relayed: its records may be partial and
    // the CNAME check does not read them. The client gets the Question with
    // TC and asks again over TCP, so the reply must at least carry the
    // Question.
    // (dns_tcp.c refuses TC=1 before it gets here.)
    truncated = truncated || len > query->udp_limit ||
                (flags & DNS_PROTOCOL_FLAG_TC) != 0;
    if (truncated && question.question_end == 0u) {
        return DNS_REPLY_REJECTED;
    }

    bool blocked = false;
    static char target[DNS_PROTOCOL_MAX_NAME_TEXT + 1u];
    if (!truncated) {
        const bool filter = (query->meta & META_FILTER_CNAME) != 0;
        const dns_response_scan_result_t scan = dns_protocol_inspect_response(
            packet, len, &question, filter ? cname_allowed : NULL, target);
        if (scan == DNS_RESPONSE_SCAN_MALFORMED) {
            return DNS_REPLY_MALFORMED;
        }
        blocked = scan == DNS_RESPONSE_SCAN_STOPPED;
    }

    dns_protocol_write_u16(packet, query->original_id);
    *out_len = len;
    if (blocked || truncated) {
        const dns_edns_t edns = {
            .state = (query->meta & META_EDNS_V0) ? DNS_EDNS_V0
                                                  : DNS_EDNS_NONE,
            .dnssec_ok = (query->meta & META_EDNS_DO) != 0,
        };
        dns_protocol_write_u16(packet + 2, query->original_flags);
        *out_len = dns_protocol_make_local_response(
            packet, cap, len, question.question_end,
            blocked ? DNS_PROTOCOL_RCODE_NXDOMAIN : 0u, &edns);
        if (*out_len == 0u) {
            return DNS_REPLY_MALFORMED;
        }
        if (truncated) {
            dns_protocol_write_u16(packet + 2,
                                   dns_protocol_read_u16(packet + 2) |
                                       DNS_PROTOCOL_FLAG_TC);
        }
    }
    if (blocked) {
        note_blocked(question.domain, target, now_s);
        ++s_stats.blocked;
        return DNS_REPLY_BLOCKED;
    }
    ++s_stats.replies;
    return DNS_REPLY_PASS;
}

size_t dns_engine_servfail(uint8_t *packet, size_t cap,
                           const dns_forwarded_t *query)
{
    const size_t len = DNS_PROTOCOL_HEADER_SIZE + query->question_len;
    memset(packet, 0, DNS_PROTOCOL_HEADER_SIZE);
    dns_protocol_write_u16(packet, query->original_id);
    dns_protocol_write_u16(packet + 2, query->original_flags);
    memcpy(packet + DNS_PROTOCOL_HEADER_SIZE, query->question,
           query->question_len);
    const dns_edns_t edns = {
        .state = (query->meta & META_EDNS_V0) ? DNS_EDNS_V0 : DNS_EDNS_NONE,
        .dnssec_ok = (query->meta & META_EDNS_DO) != 0,
    };
    return dns_protocol_make_local_response(
        packet, cap, len, len, DNS_PROTOCOL_RCODE_SERVFAIL, &edns);
}

size_t dns_engine_query(uint8_t *packet, const dns_forwarded_t *query)
{
    size_t len = DNS_PROTOCOL_HEADER_SIZE + query->question_len;
    memset(packet, 0, DNS_PROTOCOL_HEADER_SIZE);
    dns_protocol_write_u16(packet, query->upstream_id);
    dns_protocol_write_u16(packet + 2, query->original_flags);
    dns_protocol_write_u16(packet + 4, 1u); // QDCOUNT
    memcpy(packet + DNS_PROTOCOL_HEADER_SIZE, query->question,
           query->question_len);
    if (query->meta & META_EDNS_V0) {
        uint8_t *opt = packet + len;
        dns_protocol_write_u16(packet + 10, 1u); // ARCOUNT
        memset(opt, 0, 11u); // root name, extended RCODE, version 0, no data
        dns_protocol_write_u16(opt + 1, DNS_PROTOCOL_TYPE_OPT);
        dns_protocol_write_u16(opt + 3, DNS_PROTOCOL_MAX_EDNS_UDP_PAYLOAD);
        if (query->meta & META_EDNS_DO) {
            opt[7] = 0x80u;
        }
        len += 11u;
    }
    return len;
}

dns_stats_t *dns_engine_stats(void)
{
    return &s_stats;
}

void dns_engine_reset(void)
{
    s_list = NULL;
    s_pause_until = 0;
    memset(&s_stats, 0, sizeof s_stats);
    memset(s_recent, 0, sizeof s_recent);
    s_recent_count = 0;
}
