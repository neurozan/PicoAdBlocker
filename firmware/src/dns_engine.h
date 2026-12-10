// What the DNS server decides, without any sockets or clock: it takes
// bytes and the time, and returns bytes and an action. The transport in
// dns_server.c only moves packets. Everything here runs on core 0, in the
// one event loop, so there are no locks.
//
// The rules are those of the ESP32 firmware (rev14): the list and the local
// rules, CNAME chains in replies, NXDOMAIN with an SOA and EDE 15, a pause
// with a deadline, and the last blocked names.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_protocol.h"

#define DNS_RECENT_COUNT 50u
#define DNS_MAX_PAUSE_MINUTES (24u * 60u)

typedef enum {
    DNS_DROP = 0, // not a query: say nothing
    DNS_LOCAL,    // answer here (blocked, refused, error...)
    DNS_FORWARD,  // ask the router
} dns_action_t;

// What a query needs to be answered here or matched with its reply.
typedef struct {
    size_t question_end;
    dns_edns_t edns;
    uint16_t rcode;
    uint16_t original_id;
    uint16_t original_flags;
    uint64_t fingerprint;
    bool filter_cname;
} dns_plan_t;

// What a forwarded query keeps until the reply comes.
typedef struct {
    uint8_t meta;
    uint16_t upstream_id;
    uint16_t original_id;
    uint16_t original_flags;
    uint64_t fingerprint;
} dns_forwarded_t;

typedef enum {
    DNS_REPLY_REJECTED = 0, // not the reply we wait for: ignore it
    DNS_REPLY_MALFORMED,    // ours, but unusable: answer SERVFAIL
    DNS_REPLY_PASS,         // relay it
    DNS_REPLY_BLOCKED,      // a CNAME in it is blocked: now an NXDOMAIN
} dns_reply_t;

typedef struct {
    uint32_t queries;
    uint32_t blocked;
    uint32_t forwarded;
    uint32_t replies;
    uint32_t timeouts;
    uint32_t rejected_upstream;
    uint32_t errors;
} dns_stats_t;

typedef struct {
    char domain[DNS_PROTOCOL_MAX_NAME_TEXT + 1u];
    uint32_t hits;
    uint32_t last_seen_s;
    bool via_cname;
} dns_blocked_t;

// The list image read in place (NULL for none), its valid-sector bits
// (see list_lookup.h; kept by the caller) and how many domains the valid
// sectors hold.
void dns_engine_set_list(const uint8_t *image, const uint32_t *valid,
                         uint32_t domains);
uint32_t dns_engine_list_domains(void);
bool dns_engine_can_block(void); // the list or a deny rule

// Decides what to do with a query in packet[0..len). May edit the packet
// (EDNS payload clamp over UDP).
dns_action_t dns_engine_plan(uint8_t *packet, size_t len, bool tcp,
                             uint32_t now_s, dns_plan_t *plan);

// Writes the local answer for a DNS_LOCAL (or failed) plan over the query.
// Returns its length, 0 if it did not fit. Counts a block.
//
// Counting: the engine counts queries, blocks (direct and by CNAME),
// relayed replies and answers it could not build; the transport counts
// forwarded queries, timeouts, rejected replies and send errors.
size_t dns_engine_local_reply(uint8_t *packet, size_t cap, size_t len,
                              const dns_plan_t *plan);

dns_forwarded_t dns_engine_forwarded(const dns_plan_t *plan,
                                     uint16_t upstream_id);

// Checks a reply from the router and, if a CNAME in it is blocked, turns
// it into an NXDOMAIN. Counts it as a reply or as blocked. On PASS or BLOCKED, packet[0..*out_len) is ready for
// the client. `truncated` means the reply was larger than the buffer.
dns_reply_t dns_engine_reply(uint8_t *packet, size_t cap, size_t len,
                             const dns_forwarded_t *query, bool truncated,
                             uint32_t now_s, size_t *out_len);

// Header-only SERVFAIL with the client's ID and flags.
size_t dns_engine_servfail(uint8_t *packet, size_t cap,
                           const dns_forwarded_t *query);

// Protection: on, off, or paused until a deadline.
void dns_engine_set_protection(bool on);
bool dns_engine_pause(uint32_t minutes, uint32_t now_s); // 1..1440
bool dns_engine_protection(uint32_t now_s, uint32_t *pause_left_s);

// The i-th most recently blocked name (0 = newest), or NULL past the end.
const dns_blocked_t *dns_engine_recent(size_t i);

dns_stats_t *dns_engine_stats(void);

void dns_engine_reset(void); // for tests
