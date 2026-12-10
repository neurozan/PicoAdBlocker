#include "dns_engine.h"

#include <string.h>

#include "list_lookup.h"
#include "rules.h"

#define META_FILTER_CNAME 0x01u
#define META_EDNS_V0 0x02u
#define META_EDNS_DO 0x04u

typedef enum {
    PROTECTION_ON = 0,
    PROTECTION_OFF,    // until enabled again
    PROTECTION_PAUSED, // until s_pause_until
} protection_t;

typedef enum {
    CHECK_ALLOWED = 0,
    CHECK_BLOCKED,
    CHECK_EXEMPT, // a local allow rule covers it
} check_t;

typedef struct {
    dns_blocked_t entry;
    uint64_t seq; // orders entries; zero marks a free slot (never wraps)
} recent_slot_t;

static const uint8_t *s_list;
static const uint32_t *s_list_valid;
static uint32_t s_list_domains;
static protection_t s_protection = PROTECTION_ON;
static uint32_t s_pause_until; // uptime second
static dns_stats_t s_stats;
static recent_slot_t s_recent[DNS_RECENT_COUNT];
static uint64_t s_recent_seq;

void dns_engine_set_list(const uint8_t *image, const uint32_t *valid,
                         uint32_t domains)
{
    s_list = domains ? image : NULL;
    s_list_valid = valid;
    s_list_domains = domains;
}

uint32_t dns_engine_list_domains(void)
{
    return s_list_domains;
}

bool dns_engine_can_block(void)
{
    return s_list_domains > 0 || rules_any_deny();
}

// Local rules first (allow wins), then the list.
static check_t check(const char *domain)
{
    switch (rules_check(domain)) {
    case RULES_ALLOW:
        return CHECK_EXEMPT;
    case RULES_DENY:
        return CHECK_BLOCKED;
    case RULES_NO_MATCH:
        break;
    }
    return s_list &&
           list_contains_domain_or_parent(s_list, s_list_valid, domain,
                                          strlen(domain))
        ? CHECK_BLOCKED
        : CHECK_ALLOWED;
}

static void note_blocked(const char *domain, bool via_cname, uint32_t now_s)
{
    if (!domain[0]) {
        return;
    }
    recent_slot_t *slot = NULL;
    recent_slot_t *oldest = &s_recent[0];
    for (size_t i = 0; i < DNS_RECENT_COUNT; ++i) {
        recent_slot_t *candidate = &s_recent[i];
        if (candidate->seq != 0u &&
            strcmp(candidate->entry.domain, domain) == 0) {
            slot = candidate;
            break;
        }
        if (candidate->seq < oldest->seq) {
            oldest = candidate; // a free slot (seq 0) is always the oldest
        }
    }
    if (!slot) {
        slot = oldest;
        memset(&slot->entry, 0, sizeof slot->entry);
        strncpy(slot->entry.domain, domain, sizeof slot->entry.domain - 1u);
    }
    if (slot->entry.hits < UINT32_MAX) {
        ++slot->entry.hits;
    }
    slot->entry.last_seen_s = now_s;
    slot->entry.via_cname = via_cname;
    slot->seq = ++s_recent_seq;
}

const dns_blocked_t *dns_engine_recent(size_t i)
{
    // Walk down from the newest; fifty entries, so a scan per step is fine.
    uint64_t newer_than = UINT64_MAX;
    const recent_slot_t *found = NULL;
    for (size_t step = 0; step <= i; ++step) {
        found = NULL;
        for (size_t k = 0; k < DNS_RECENT_COUNT; ++k) {
            const recent_slot_t *c = &s_recent[k];
            if (c->seq != 0u && c->seq < newer_than &&
                (!found || c->seq > found->seq)) {
                found = c;
            }
        }
        if (!found) {
            return NULL;
        }
        newer_than = found->seq;
    }
    return &found->entry;
}

// A pause ends the first time anyone looks after its deadline.
bool dns_engine_protection(uint32_t now_s, uint32_t *pause_left_s)
{
    if (pause_left_s) {
        *pause_left_s = 0;
    }
    if (s_protection == PROTECTION_PAUSED) {
        if (now_s < s_pause_until) {
            if (pause_left_s) {
                *pause_left_s = s_pause_until - now_s;
            }
            return false;
        }
        s_protection = PROTECTION_ON;
    }
    return s_protection == PROTECTION_ON;
}

void dns_engine_set_protection(bool on)
{
    s_protection = on ? PROTECTION_ON : PROTECTION_OFF;
}

bool dns_engine_pause(uint32_t minutes, uint32_t now_s)
{
    if (minutes == 0 || minutes > DNS_MAX_PAUSE_MINUTES) {
        return false;
    }
    s_protection = PROTECTION_PAUSED;
    s_pause_until = now_s + minutes * 60u;
    return true;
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
    if (!tcp && edns == DNS_EDNS_V0) {
        dns_protocol_clamp_edns_udp_payload(packet, len,
                                            question.question_end,
                                            &plan->edns);
    }

    // No designated encrypted resolver here: answer the special zone
    // locally with no records (RFC 9462).
    const size_t n = strlen(question.domain);
    const size_t zone = sizeof "resolver.arpa" - 1u;
    if (question.qclass == DNS_PROTOCOL_CLASS_IN && n >= zone &&
        strcmp(question.domain + n - zone, "resolver.arpa") == 0 &&
        (n == zone || question.domain[n - zone - 1u] == '.')) {
        return DNS_LOCAL;
    }

    const bool filter = dns_engine_protection(now_s, NULL) &&
                        question.qclass == DNS_PROTOCOL_CLASS_IN;
    const check_t match = filter ? check(question.domain) : CHECK_ALLOWED;
    if (match == CHECK_BLOCKED) {
        plan->rcode = DNS_PROTOCOL_RCODE_NXDOMAIN;
        note_blocked(question.domain, false, now_s);
        return DNS_LOCAL;
    }

    plan->fingerprint = dns_protocol_question_fingerprint(&question);
    // An allow rule for the question also allows its CNAME chain.
    plan->filter_cname = filter && match != CHECK_EXEMPT;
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
    return (dns_forwarded_t){
        .meta = meta,
        .upstream_id = upstream_id,
        .original_id = plan->original_id,
        .original_flags = plan->original_flags,
        .fingerprint = plan->fingerprint,
    };
}

static bool cname_allowed(const char *target, void *ctx)
{
    (void)ctx;
    return check(target) != CHECK_BLOCKED;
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
    // A cut reply must at least carry our Question before it can ask the
    // client to retry over TCP; its records are never relayed.
    if (truncated && question.question_end == 0u) {
        return DNS_REPLY_REJECTED;
    }

    bool blocked = false;
    if (!truncated) {
        const bool filter = (query->meta & META_FILTER_CNAME) &&
                            dns_engine_can_block();
        const dns_response_scan_result_t scan = dns_protocol_inspect_response(
            packet, len, &question, filter ? cname_allowed : NULL, NULL);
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
        note_blocked(question.domain, true, now_s);
        ++s_stats.blocked;
        return DNS_REPLY_BLOCKED;
    }
    ++s_stats.replies;
    return DNS_REPLY_PASS;
}

size_t dns_engine_servfail(uint8_t *packet, size_t cap,
                           const dns_forwarded_t *query)
{
    if (cap < DNS_PROTOCOL_HEADER_SIZE) {
        return 0;
    }
    memset(packet, 0, DNS_PROTOCOL_HEADER_SIZE);
    dns_protocol_write_u16(packet, query->original_id);
    dns_protocol_write_u16(packet + 2, query->original_flags);
    return dns_protocol_make_local_response(packet, cap,
                                            DNS_PROTOCOL_HEADER_SIZE, 0,
                                            DNS_PROTOCOL_RCODE_SERVFAIL,
                                            NULL);
}

dns_stats_t *dns_engine_stats(void)
{
    return &s_stats;
}

void dns_engine_reset(void)
{
    s_list = NULL;
    s_list_valid = NULL;
    s_list_domains = 0;
    s_protection = PROTECTION_ON;
    s_pause_until = 0;
    memset(&s_stats, 0, sizeof s_stats);
    memset(s_recent, 0, sizeof s_recent);
    s_recent_seq = 0;
    rules_clear();
}
