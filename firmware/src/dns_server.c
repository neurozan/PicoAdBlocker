#include "dns_server.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "dns_engine.h"
#include "dns_tcp.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/udp.h"
#include "pico/rand.h"
#include "uptime.h"

#define DNS_PORT 53
#define PENDING_COUNT 64
#define DNS_TIMEOUT_MS 2500u

typedef struct {
    bool used;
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

static pending_t *find_pending(uint16_t id)
{
    for (size_t i = 0; i < PENDING_COUNT; ++i) {
        if (s_pending[i].used && s_pending[i].query.upstream_id == id) {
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

// A random ID that no query in flight uses, from the RP2350's TRNG. At
// most 64 of 65536 are taken, so the first try nearly always does.
static uint16_t new_upstream_id(void)
{
    uint16_t id;
    do {
        id = (uint16_t)get_rand_32();
    } while (find_pending(id));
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
    ip_addr_t router;
    if (!slot || !upstream_addr(&router)) {
        ++dns_engine_stats()->errors;
        plan.rcode = DNS_PROTOCOL_RCODE_SERVFAIL;
        reply_local(addr, port, len, &plan);
        return;
    }
    const uint16_t id = new_upstream_id();
    dns_protocol_write_u16(s_buf, id);
    if (!send_to(s_upstream, &router, DNS_PORT, s_buf, len)) {
        ++dns_engine_stats()->errors;
        dns_protocol_write_u16(s_buf, plan.original_id);
        plan.rcode = DNS_PROTOCOL_RCODE_SERVFAIL;
        reply_local(addr, port, len, &plan);
        return;
    }
    *slot = (pending_t){
        .used = true,
        .query = dns_engine_forwarded(&plan, s_buf, id),
        .client_port = port,
        .expires_ms = uptime_ms() + DNS_TIMEOUT_MS,
    };
    ip_addr_copy(slot->client, *addr);
    ++dns_engine_stats()->forwarded;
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
        ? find_pending(dns_protocol_read_u16(s_buf))
        : NULL;
    size_t out = 0;
    const dns_reply_t result =
        slot ? dns_engine_reply(s_buf, sizeof s_buf, len, &slot->query,
                                truncated, uptime_s(), &out)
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
        if (!send_to(s_clients, &slot->client, slot->client_port, s_buf,
                     out)) {
            ++stats->errors;
        }
        break;
    }
    slot->used = false;
}

void dns_server_poll(uint32_t now)
{
    for (size_t i = 0; i < PENDING_COUNT; ++i) {
        pending_t *p = &s_pending[i];
        if (p->used && (int32_t)(now - p->expires_ms) >= 0) {
            ++dns_engine_stats()->timeouts;
            reply_servfail(p);
            p->used = false;
        }
    }
    dns_tcp_poll(now);
}

void dns_server_start(void)
{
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
}
