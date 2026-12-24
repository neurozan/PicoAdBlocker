#include "dns_server.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "dns_engine.h"
#include "config.h"
#include "dns_tcp.h"
#include "dot.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/udp.h"
#include "pico/rand.h"
#include "uptime.h"

#define DNS_PORT 53
#define PENDING_COUNT 64

typedef struct {
    bool used;
    bool dot;      // for DNS over TLS, not for the router
    bool dot_sent; // on the present connection
    dns_forwarded_t query;
    ip_addr_t client;
    u16_t client_port;
    uint32_t expires_ms;
} pending_t;

static uint8_t s_buf[DNS_PROTOCOL_MAX_UDP_PACKET];
static pending_t s_pending[PENDING_COUNT];
static struct udp_pcb *s_clients;  // port 53
static struct udp_pcb *s_upstream; // random port, talks to the router

// The router: the DHCP gateway, as in the ESP32 firmware.
static bool upstream_addr(ip_addr_t *out)
{
    if (!netif_default || ip4_addr_isany(netif_ip4_gw(netif_default))) {
        return false;
    }
    ip_addr_copy_from_ip4(*out, *netif_ip4_gw(netif_default));
    return true;
}

static bool send_to(struct udp_pcb *pcb, const ip_addr_t *addr, u16_t port,
                    const uint8_t *data, size_t len)
{
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)len, PBUF_RAM);
    if (!p) {
        return false;
    }
    memcpy(p->payload, data, len);
    const err_t err = udp_sendto(pcb, p, addr, port);
    pbuf_free(p);
    return err == ERR_OK;
}

static void reply_local(const ip_addr_t *addr, u16_t port, size_t len,
                        const dns_plan_t *plan)
{
    const size_t out = dns_engine_local_reply(s_buf, sizeof s_buf, len, plan);
    if (out && !send_to(s_clients, addr, port, s_buf, out)) {
        ++dns_engine_stats()->errors;
    }
}

static void reply_servfail(const pending_t *p)
{
    uint8_t out[DNS_SERVFAIL_MAX];
    const size_t n = dns_engine_servfail(out, sizeof out, &p->query);
    if (!n || !send_to(s_clients, &p->client, p->client_port, out, n)) {
        ++dns_engine_stats()->errors;
    }
}

static pending_t *find_pending(uint16_t id, bool dot)
{
    for (size_t i = 0; i < PENDING_COUNT; ++i) {
        if (s_pending[i].used && s_pending[i].dot == dot &&
            s_pending[i].query.upstream_id == id) {
            return &s_pending[i];
        }
    }
    return NULL;
}

static pending_t *free_pending(void)
{
    for (size_t i = 0; i < PENDING_COUNT; ++i) {
        if (!s_pending[i].used) {
            return &s_pending[i];
        }
    }
    return NULL;
}

// From the RP2350's TRNG. At most 65 of 65536 are taken (the UDP queries and
// the TCP client's), so the first try nearly always does.
uint16_t dns_server_new_id(bool dot)
{
    uint16_t id;
    do {
        id = (uint16_t)get_rand_32();
    } while (find_pending(id, dot) || (dot && dns_tcp_dot_id(id)));
    return id;
}

static void on_client(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                      const ip_addr_t *addr, u16_t port)
{
    (void)arg;
    (void)pcb;
    if (p->tot_len > sizeof s_buf) {
        ++dns_engine_stats()->errors; // larger than any query we accept
        pbuf_free(p);
        return;
    }
    // lwIP allows addr to point into p: copied before p is freed.
    ip_addr_t client;
    ip_addr_copy(client, *addr);
    addr = &client;
    const size_t len = pbuf_copy_partial(p, s_buf, sizeof s_buf, 0);
    pbuf_free(p);

    dns_plan_t plan;
    const dns_action_t action =
        dns_engine_plan(s_buf, len, false, uptime_s(), &plan);
    if (action == DNS_DROP) {
        return;
    }
    if (action == DNS_LOCAL) {
        reply_local(addr, port, len, &plan);
        return;
    }

    pending_t *slot = free_pending();
    const bool dot = DNS_OVER_TLS && !plan.local_name;
    ip_addr_t router;
    if (!slot || !(dot ? dot_wanted() : upstream_addr(&router))) {
        ++dns_engine_stats()->errors;
        plan.rcode = DNS_PROTOCOL_RCODE_SERVFAIL;
        reply_local(addr, port, len, &plan);
        return;
    }
    const uint16_t id = dns_server_new_id(dot);
    dns_protocol_write_u16(s_buf, id);
    if (!dot && !send_to(s_upstream, &router, DNS_PORT, s_buf, len)) {
        ++dns_engine_stats()->errors;
        dns_protocol_write_u16(s_buf, plan.original_id);
        plan.rcode = DNS_PROTOCOL_RCODE_SERVFAIL;
        reply_local(addr, port, len, &plan);
        return;
    }
    *slot = (pending_t){
        .used = true,
        .dot = dot,
        .query = dns_engine_forwarded(&plan, s_buf, id),
        .client_port = port,
        .expires_ms = uptime_ms() + DNS_TIMEOUT_MS,
    };
    ip_addr_copy(slot->client, *addr);
    ++dns_engine_stats()->forwarded;
}

// Answers the client of `slot` with the reply in packet[0..len), if it is
// one.
static void on_reply(pending_t *slot, uint8_t *packet, size_t cap, size_t len,
                     bool truncated)
{
    size_t out = 0;
    const dns_reply_t result =
        slot ? dns_engine_reply(packet, cap, len, &slot->query, truncated,
                                uptime_s(), &out)
             : DNS_REPLY_REJECTED;
    dns_stats_t *stats = dns_engine_stats();
    switch (result) {
    case DNS_REPLY_REJECTED:
        ++stats->rejected_upstream;
        return;
    case DNS_REPLY_MALFORMED:
        ++stats->rejected_upstream;
        reply_servfail(slot);
        break;
    case DNS_REPLY_PASS:
    case DNS_REPLY_BLOCKED:
        if (!send_to(s_clients, &slot->client, slot->client_port, packet,
                     out)) {
            ++stats->errors;
        }
        break;
    }
    slot->used = false;
}

static void on_upstream(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                        const ip_addr_t *addr, u16_t port)
{
    (void)arg;
    (void)pcb;
    ip_addr_t router;
    // Only the router may answer, and only from port 53.
    if (!upstream_addr(&router) || !ip_addr_cmp(addr, &router) ||
        port != DNS_PORT) {
        ++dns_engine_stats()->rejected_upstream;
        pbuf_free(p);
        return;
    }
    const bool truncated = p->tot_len > sizeof s_buf;
    const size_t len = pbuf_copy_partial(p, s_buf, sizeof s_buf, 0);
    pbuf_free(p);

    pending_t *slot = len >= DNS_PROTOCOL_HEADER_SIZE
        ? find_pending(dns_protocol_read_u16(s_buf), false)
        : NULL;
    on_reply(slot, s_buf, sizeof s_buf, len, truncated);
}

// ---- DNS over TLS (dot.h), for the UDP clients here and the TCP one ---------

static size_t dot_next(uint8_t *msg)
{
    for (size_t i = 0; i < PENDING_COUNT; ++i) {
        pending_t *p = &s_pending[i];
        if (p->used && p->dot && !p->dot_sent) {
            p->dot_sent = true;
            return dns_engine_query(msg, &p->query);
        }
    }
    return dns_tcp_dot_next(msg);
}

static void dot_reply(uint16_t id, uint8_t *msg, size_t len, size_t at,
                      size_t total)
{
    if (dns_tcp_dot_reply(id, msg, len, at, total) || at > 0) {
        return; // the TCP client's, or the rest of a reply already used
    }
    on_reply(find_pending(id, true), msg, DNS_PROTOCOL_MAX_UDP_PACKET, len,
             len < total);
}

static void dot_unsend(void)
{
    bool waiting = dns_tcp_dot_unsend();
    for (size_t i = 0; i < PENDING_COUNT; ++i) {
        pending_t *p = &s_pending[i];
        if (p->used && p->dot) {
            p->dot_sent = false;
            waiting = true;
        }
    }
    if (waiting) {
        dot_wanted();
    }
}

static void dot_fail(void)
{
    for (size_t i = 0; i < PENDING_COUNT; ++i) {
        pending_t *p = &s_pending[i];
        if (p->used && p->dot) {
            ++dns_engine_stats()->errors;
            reply_servfail(p);
            p->used = false;
        }
    }
    dns_tcp_dot_fail();
}

bool dns_server_poll(uint32_t now)
{
    dot_read(now); // before the deadlines: a reply that is here counts
    for (size_t i = 0; i < PENDING_COUNT; ++i) {
        pending_t *p = &s_pending[i];
        if (p->used && (int32_t)(now - p->expires_ms) >= 0) {
            ++dns_engine_stats()->timeouts;
            reply_servfail(p);
            p->used = false;
            if (p->dot_sent) {
                dot_timed_out(p->expires_ms - DNS_TIMEOUT_MS, now);
            }
        }
    }
    dns_tcp_poll(now);
    return dot_poll(now);
}

bool dns_server_start(void)
{
    static const dot_handler_t dot = {dot_next, dot_reply, dot_unsend,
                                      dot_fail};
    if (!dot_start(&dot)) {
        return false;
    }
    // Only at boot, with nothing else bound yet: these do not fail. A
    // random source port as well as random IDs makes forged replies much
    // harder to land.
    s_clients = udp_new_ip_type(IPADDR_TYPE_V4);
    s_upstream = udp_new_ip_type(IPADDR_TYPE_V4);
    udp_bind(s_clients, IP_ANY_TYPE, DNS_PORT);
    udp_bind(s_upstream, IP_ANY_TYPE,
             (u16_t)(49152u + get_rand_32() % 16384u));
    udp_recv(s_clients, on_client, NULL);
    udp_recv(s_upstream, on_upstream, NULL);
    dns_tcp_start();
    printf("dns: listening on port 53\n");
    return true;
}
