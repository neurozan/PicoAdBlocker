// Tests for DNS over TCP (dns_tcp.c) on the PC, with the real DNS engine
// and a fake of lwIP's raw TCP API (tests/fake/lwip/tcp.h). The test plays
// both the client and the router: it hands the module bytes in pieces of
// any size, accepts its connections to the router and answers them, and
// checks what reaches the client, in what order, and how each connection
// ends. Every call on a pcb the module already closed or aborted fails.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_engine.h"
#include "dns_protocol.h"
#include "dns_server.h"
#include "dns_tcp.h"
#include "dot.h"
#include "list_build.h"
#include "list_lookup.h"
#include "list_verify.h"
#include "lwip/tcp.h"
#include "pico/rand.h"
#include "pico/time.h"

// ---- the fake lwIP ---------------------------------------------------------

static uint64_t g_now_us = 1000000u;
static uint32_t g_rand = 1u;
static struct netif g_netif = {{0x0101a8c0u}}; // 192.168.1.1
struct netif *netif_default = &g_netif;

static struct tcp_pcb *g_listen;
static struct tcp_pcb *g_router; // the module's last connection to it
static size_t g_sndbuf = 11680u;
static int g_write_fails; // the next tcp_write()s that find no memory
static bool g_answer_fails; // router(): the first write of the answer too
static bool g_query_fails;  // router(): the first write of the query too
static bool g_new_fails;

uint64_t time_us_64(void)
{
    return g_now_us;
}

uint32_t get_rand_32(void)
{
    g_rand = g_rand * 1103515245u + 12345u;
    return g_rand >> 8;
}

// DNS over TLS is off in this build (tests/test_dot.py has it).
uint16_t dns_server_new_id(bool dot)
{
    assert(!dot);
    return (uint16_t)get_rand_32();
}

bool dot_wanted(void)
{
    abort();
}

void dot_timed_out(uint32_t sent_ms, uint32_t now_ms)
{
    (void)sent_ms;
    (void)now_ms;
    abort();
}

static void alive(const struct tcp_pcb *p)
{
    assert(p && !p->closed && !p->aborted);
}

static struct tcp_pcb **g_all; // every pcb, freed at the end: the test
static size_t g_count;         // looks at them after they end

static struct tcp_pcb *new_pcb(void)
{
    struct tcp_pcb *p = calloc(1, sizeof *p);
    g_all = realloc(g_all, (g_count + 1) * sizeof *g_all);
    assert(p && g_all);
    g_all[g_count++] = p;
    p->sndbuf = g_sndbuf;
    return p;
}

struct tcp_pcb *tcp_new_ip_type(uint8_t type)
{
    (void)type;
    return g_new_fails ? NULL : new_pcb();
}

err_t tcp_bind(struct tcp_pcb *pcb, const ip_addr_t *addr, u16_t port)
{
    (void)addr;
    alive(pcb);
    pcb->port = port;
    return ERR_OK;
}

struct tcp_pcb *tcp_listen_with_backlog(struct tcp_pcb *pcb, u8_t backlog)
{
    (void)backlog;
    alive(pcb);
    pcb->listening = true;
    g_listen = pcb;
    return pcb;
}

void tcp_accept(struct tcp_pcb *pcb, tcp_accept_fn accept)
{
    alive(pcb);
    pcb->accept = accept;
}

void tcp_arg(struct tcp_pcb *pcb, void *arg)
{
    alive(pcb);
    pcb->arg = arg;
}

void tcp_recv(struct tcp_pcb *pcb, tcp_recv_fn recv)
{
    alive(pcb);
    pcb->recv = recv;
}

void tcp_sent(struct tcp_pcb *pcb, tcp_sent_fn sent)
{
    alive(pcb);
    pcb->sent = sent;
}

void tcp_err(struct tcp_pcb *pcb, tcp_err_fn err)
{
    alive(pcb);
    pcb->errf = err;
}

err_t tcp_connect(struct tcp_pcb *pcb, const ip_addr_t *addr, u16_t port,
                  tcp_connected_fn connected)
{
    alive(pcb);
    pcb->connecting = true;
    pcb->remote = *addr;
    pcb->port = port;
    pcb->connected = connected;
    g_router = pcb;
    return ERR_OK;
}

err_t tcp_write(struct tcp_pcb *pcb, const void *data, u16_t len, u8_t flags)
{
    alive(pcb);
    assert(flags & TCP_WRITE_FLAG_COPY);
    if (len > pcb->sndbuf || g_write_fails > 0) {
        g_write_fails -= g_write_fails > 0;
        return ERR_MEM;
    }
    assert(pcb->out_len + len <= sizeof pcb->out);
    memcpy(pcb->out + pcb->out_len, data, len);
    pcb->out_len += len;
    pcb->sndbuf -= len;
    pcb->unacked += len;
    return ERR_OK;
}

err_t tcp_output(struct tcp_pcb *pcb)
{
    alive(pcb);
    return ERR_OK;
}

u16_t tcp_sndbuf(const struct tcp_pcb *pcb)
{
    alive(pcb);
    return (u16_t)pcb->sndbuf;
}

void tcp_recved(struct tcp_pcb *pcb, u16_t len)
{
    (void)len;
    alive(pcb);
}

err_t tcp_close(struct tcp_pcb *pcb)
{
    alive(pcb);
    pcb->closed = true; // lwIP still sends what is queued, then FIN
    return ERR_OK;
}

void tcp_abort(struct tcp_pcb *pcb)
{
    alive(pcb);
    pcb->aborted = true;
    if (pcb->errf) { // as lwIP does
        pcb->errf(pcb->arg, ERR_ABRT);
    }
}

u8_t pbuf_free(struct pbuf *p)
{
    while (p) {
        struct pbuf *next = p->next;
        free(p->payload);
        free(p);
        p = next;
    }
    return 1;
}

// ---- driving it ------------------------------------------------------------

// A callback that aborted its own pcb must say so (ERR_ABRT), and only then.
static void returned(const struct tcp_pcb *p, err_t r)
{
    assert((r == ERR_ABRT) == p->aborted);
    assert(r == ERR_OK || r == ERR_ABRT);
}

// One recv callback with `len` bytes, as a chain of pbufs of `piece` bytes.
static void deliver(struct tcp_pcb *p, const uint8_t *data, size_t len,
                    size_t piece)
{
    alive(p);
    assert(p->recv && len > 0 && piece > 0);
    struct pbuf *head = NULL, **tail = &head;
    for (size_t at = 0; at < len; at += piece) {
        const size_t n = len - at < piece ? len - at : piece;
        struct pbuf *q = calloc(1, sizeof *q);
        q->payload = malloc(n);
        memcpy(q->payload, data + at, n);
        q->len = (u16_t)n;
        *tail = q;
        tail = &q->next;
    }
    for (struct pbuf *q = head; q; q = q->next) {
        q->tot_len = 0;
        for (struct pbuf *r = q; r; r = r->next) {
            q->tot_len = (u16_t)(q->tot_len + r->len);
        }
    }
    returned(p, p->recv(p->arg, p, head, ERR_OK));
}

static void fin(struct tcp_pcb *p)
{
    alive(p);
    returned(p, p->recv(p->arg, p, NULL, ERR_OK));
}

// The peer acknowledges everything: room again, and a sent callback.
static void ack(struct tcp_pcb *p)
{
    if (p->closed || p->aborted || p->unacked == 0) {
        return;
    }
    const size_t n = p->unacked;
    p->unacked = 0;
    p->sndbuf += n;
    if (p->sent) {
        returned(p, p->sent(p->arg, p, (u16_t)n));
    }
}

static void poll_at(uint64_t us)
{
    g_now_us = us;
    dns_tcp_poll((uint32_t)(g_now_us / 1000u));
}

static void advance_ms(uint32_t ms)
{
    poll_at(g_now_us + (uint64_t)ms * 1000u);
}

static struct tcp_pcb *connect_client(void)
{
    struct tcp_pcb *p = new_pcb();
    const err_t r = g_listen->accept(g_listen->arg, p, ERR_OK);
    returned(p, r);
    return p;
}

// ---- DNS bytes -------------------------------------------------------------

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

// A query framed for TCP: two bytes of length, then the message.
static size_t framed_query(uint8_t *f, uint16_t id, const char *name)
{
    uint8_t *m = f + 2;
    memset(m, 0, DNS_PROTOCOL_HEADER_SIZE);
    dns_protocol_write_u16(m, id);
    dns_protocol_write_u16(m + 2, DNS_PROTOCOL_FLAG_RD);
    dns_protocol_write_u16(m + 4, 1);
    size_t pos = wire_name(m, DNS_PROTOCOL_HEADER_SIZE, name);
    dns_protocol_write_u16(m + pos, 1); // A
    dns_protocol_write_u16(m + pos + 2, DNS_PROTOCOL_CLASS_IN);
    pos += 4;
    dns_protocol_write_u16(f, (uint16_t)pos);
    return 2 + pos;
}

// The frames in p->out from byte *at on: the next whole one, if any.
static const uint8_t *next_frame(const struct tcp_pcb *p, size_t *at,
                                 size_t *len)
{
    if (p->out_len - *at < 2) {
        return NULL;
    }
    const size_t n = dns_protocol_read_u16(p->out + *at);
    if (p->out_len - *at - 2 < n) {
        return NULL;
    }
    const uint8_t *m = p->out + *at + 2;
    *len = n;
    *at += 2 + n;
    return m;
}

typedef enum { ROUTER_ANSWERS, ROUTER_SILENT, ROUTER_CLOSES, ROUTER_TC } router_t;

// Plays the router on the module's last connection: accepts it, reads the
// query, and answers it (with an A record, or `extra` bytes of padding in
// an additional record), in pieces of `piece` bytes.
static void router(router_t how, size_t piece, size_t extra)
{
    struct tcp_pcb *r = g_router;
    alive(r);
    assert(r->connecting && r->remote.addr == g_netif.gw.addr && r->port == 53);
    g_write_fails = g_query_fails;
    returned(r, r->connected(r->arg, r, ERR_OK));
    if (r->aborted || r->closed) {
        return;
    }
    if (g_query_fails) { // nothing in flight: the next poll sends it
        assert(r->out_len == 0 && g_write_fails == 0);
        advance_ms(1);
    }
    while (r->unacked) { // the query may need room more than once
        ack(r);
    }
    size_t at = 0, qlen = 0;
    const uint8_t *q = next_frame(r, &at, &qlen);
    assert(q && at == r->out_len); // exactly one query
    if (how == ROUTER_SILENT) {
        return;
    }
    if (how == ROUTER_CLOSES) {
        fin(r);
        return;
    }
    static uint8_t f[70000];
    uint8_t *m = f + 2;
    memcpy(m, q, qlen);
    uint16_t flags = DNS_PROTOCOL_FLAG_QR | DNS_PROTOCOL_FLAG_RD |
                     DNS_PROTOCOL_FLAG_RA;
    if (how == ROUTER_TC) {
        flags |= DNS_PROTOCOL_FLAG_TC;
    }
    dns_protocol_write_u16(m + 2, flags);
    size_t pos = qlen;
    const uint8_t a[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1};
    memcpy(m + pos, a, sizeof a);
    pos += sizeof a;
    dns_protocol_write_u16(m + 6, 1);
    if (extra) { // an additional TXT record of `extra` bytes
        const uint8_t h[] = {0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60};
        memcpy(m + pos, h, sizeof h);
        pos += sizeof h;
        dns_protocol_write_u16(m + pos, (uint16_t)extra);
        pos += 2;
        for (size_t i = 0; i < extra; i += 256) {
            const size_t n = extra - i < 256 ? extra - i : 256;
            m[pos + i] = (uint8_t)(n - 1);
            memset(m + pos + i + 1, 'x', n - 1);
        }
        pos += extra;
        dns_protocol_write_u16(m + 10, 1);
    }
    dns_protocol_write_u16(f, (uint16_t)pos);
    const uint8_t junk[] = {1, 2, 3}; // past the reply: ignored
    memcpy(f + 2 + pos, junk, sizeof junk);
    g_write_fails = g_answer_fails;
    deliver(r, f, 2 + pos + sizeof junk, piece);
}

// The answers the client got, from byte *at on, checked: ID and RCODE.
static void expect_answer(const struct tcp_pcb *c, size_t *at, uint16_t id,
                          uint16_t rcode)
{
    size_t len = 0;
    const uint8_t *m = next_frame(c, at, &len);
    assert(m && len >= DNS_PROTOCOL_HEADER_SIZE);
    assert(dns_protocol_read_u16(m) == id);
    const uint16_t flags = dns_protocol_read_u16(m + 2);
    assert(flags & DNS_PROTOCOL_FLAG_QR);
    assert((flags & DNS_PROTOCOL_RCODE_MASK) == rcode);
    assert(dns_protocol_read_u16(m + 4) == 1); // the Question goes back
}

static void no_more(const struct tcp_pcb *c, size_t at)
{
    assert(c->out_len == at);
}

// ---- the list --------------------------------------------------------------

static uint8_t *s_copy;

static void write_page(unsigned sector, size_t offset,
                       const uint8_t page[LIST_BUILD_PAGE])
{
    memcpy(s_copy + (size_t)(1u + sector) * LIST_SECTOR_SIZE + offset, page,
           LIST_BUILD_PAGE);
}

static void make_list(void)
{
    static list_build_t b;
    static const char text[] = "ads.example.com\n";
    s_copy = malloc(LIST_COPY_SIZE);
    assert(s_copy);
    memset(s_copy, 0xff, LIST_COPY_SIZE);
    list_build_begin(&b, write_page);
    list_build_feed(&b, (const uint8_t *)text, sizeof text - 1);
    list_build_end(&b);
    list_build_header(&b, 1, s_copy);
    assert(list_copy_valid(s_copy));
}

static void reset(void)
{
    dns_engine_reset();
    dns_engine_set_list(s_copy);
    g_sndbuf = 11680u;
    g_write_fails = 0;
    g_answer_fails = false;
    g_query_fails = false;
    g_new_fails = false;
    g_netif.gw.addr = 0x0101a8c0u;
    g_router = NULL;
    advance_ms(60000); // whatever came before has timed out
}

static void expect_closed(const struct tcp_pcb *c)
{
    assert(c->closed && !c->aborted);
}

// ---- the tests -------------------------------------------------------------

static void test_one_query(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0xaaaa, "www.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    // The router gets the same query under an ID of the board's own.
    router(ROUTER_ANSWERS, 4096, 0);
    assert(g_router->closed);
    size_t at = 0;
    expect_answer(c, &at, 0xaaaa, 0);
    no_more(c, at);
    ack(c);
    // The connection stays open for another query, IDLE_MS long.
    advance_ms(1900);
    alive(c);
    advance_ms(200);
    expect_closed(c);
    assert(dns_engine_stats()->forwarded == 1);
}

// glibc: A and AAAA in one write, both answers expected on the connection.
static void test_two_queries_in_one_segment(void)
{
    reset();
    uint8_t f[600];
    size_t n = framed_query(f, 0x1111, "one.example.org");
    n += framed_query(f + n, 0x2222, "two.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    router(ROUTER_ANSWERS, 4096, 0);
    advance_ms(1); // the second waits for the loop
    router(ROUTER_ANSWERS, 4096, 0);
    size_t at = 0;
    expect_answer(c, &at, 0x1111, 0);
    expect_answer(c, &at, 0x2222, 0);
    no_more(c, at);
    alive(c);
}

// A listed name is answered here, NXDOMAIN, without the router; mixed with
// forwarded ones, every answer comes in the order asked.
static void test_order_with_local_answers(void)
{
    reset();
    uint8_t f[900];
    size_t n = framed_query(f, 1, "ads.example.com");
    n += framed_query(f + n, 2, "www.example.org");
    n += framed_query(f + n, 3, "x.ads.example.com");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, 7);
    advance_ms(1);
    router(ROUTER_ANSWERS, 1, 0);
    advance_ms(1);
    size_t at = 0;
    expect_answer(c, &at, 1, DNS_PROTOCOL_RCODE_NXDOMAIN);
    expect_answer(c, &at, 2, 0);
    expect_answer(c, &at, 3, DNS_PROTOCOL_RCODE_NXDOMAIN);
    no_more(c, at);
}

// Any cut of the bytes, any pbuf sizes, any timing: the same answers.
static void test_any_cut(void)
{
    for (unsigned seed = 1; seed <= 400; ++seed) {
        reset();
        srand(seed);
        uint8_t f[1200];
        const char *names[] = {"a.example.org", "ads.example.com",
                               "b.example.org", "c.example.org"};
        const unsigned count = 1u + (unsigned)rand() % 4u;
        size_t n = 0;
        for (unsigned i = 0; i < count; ++i) {
            n += framed_query(f + n, (uint16_t)(100u + i), names[i]);
        }
        struct tcp_pcb *c = connect_client();
        size_t sent = 0;
        for (int step = 0; step < 200 && !c->closed && !c->aborted; ++step) {
            if (sent < n && rand() % 2) {
                size_t k = 1u + (size_t)rand() % 40u;
                if (k > n - sent) {
                    k = n - sent;
                }
                deliver(c, f + sent, k, 1u + (size_t)rand() % 9u);
                sent += k;
            }
            if (g_router && !g_router->closed && !g_router->aborted &&
                g_router->out_len == 0 && rand() % 2) {
                router(ROUTER_ANSWERS, 1u + (size_t)rand() % 50u, 0);
            }
            if (rand() % 2) {
                ack(c);
            }
            advance_ms(1);
        }
        size_t at = 0;
        for (unsigned i = 0; i < count; ++i) {
            expect_answer(c, &at, (uint16_t)(100u + i),
                          i == 1 ? DNS_PROTOCOL_RCODE_NXDOMAIN : 0);
        }
        no_more(c, at);
    }
}

// The client closes its side after asking: the answers still go out, then
// our FIN, IDLE_MS after the last.
static void test_client_done_after_asking(void)
{
    reset();
    uint8_t f[600];
    size_t n = framed_query(f, 0x10, "one.example.org");
    n += framed_query(f + n, 0x20, "two.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    fin(c);
    router(ROUTER_ANSWERS, 4096, 0);
    advance_ms(1);
    router(ROUTER_ANSWERS, 4096, 0);
    size_t at = 0;
    expect_answer(c, &at, 0x10, 0);
    expect_answer(c, &at, 0x20, 0);
    advance_ms(2100);
    expect_closed(c);
}

static void test_client_done_with_nothing_asked(void)
{
    reset();
    struct tcp_pcb *c = connect_client();
    fin(c);
    expect_closed(c);
    // Half a query, then gone: nothing to answer.
    c = connect_client();
    const uint8_t half[] = {0, 40, 1, 2, 3};
    deliver(c, half, sizeof half, 2);
    fin(c);
    expect_closed(c);
    assert(c->out_len == 0);
}

static void test_router_failures(void)
{
    const router_t ways[] = {ROUTER_SILENT, ROUTER_CLOSES, ROUTER_TC};
    for (unsigned w = 0; w < 3; ++w) {
        reset();
        uint8_t f[300];
        const size_t n = framed_query(f, 0x7777, "www.example.org");
        struct tcp_pcb *c = connect_client();
        deliver(c, f, n, n);
        router(ways[w], 4096, 0);
        if (ways[w] == ROUTER_SILENT) {
            advance_ms(2600); // UPSTREAM_MS
            assert(g_router->aborted);
            assert(dns_engine_stats()->timeouts == 1);
        }
        size_t at = 0;
        expect_answer(c, &at, 0x7777, DNS_PROTOCOL_RCODE_SERVFAIL);
        no_more(c, at);
        alive(c); // and the client may ask again
        deliver(c, f, n, n);
        router(ROUTER_ANSWERS, 4096, 0);
        expect_answer(c, &at, 0x7777, 0);
    }
}

static void test_no_router(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0x99, "www.example.org");
    struct tcp_pcb *c = connect_client();
    g_netif.gw.addr = 0; // no gateway from DHCP
    deliver(c, f, n, n);
    size_t at = 0;
    expect_answer(c, &at, 0x99, DNS_PROTOCOL_RCODE_SERVFAIL);
    g_netif.gw.addr = 0x0101a8c0u;
    g_new_fails = true; // no pcb for the router
    deliver(c, f, n, n);
    expect_answer(c, &at, 0x99, DNS_PROTOCOL_RCODE_SERVFAIL);
    no_more(c, at);
}

static void test_one_client_at_a_time(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0x5555, "www.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    struct tcp_pcb *other = connect_client();
    assert(other->aborted);
    router(ROUTER_ANSWERS, 4096, 0);
    size_t at = 0;
    expect_answer(c, &at, 0x5555, 0);
}

// More than the small buffer holds while busy: the answer under way goes
// out, then the connection closes; the client asks again elsewhere.
static void test_too_much_while_busy(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0x4444, "www.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    uint8_t lots[600];
    memset(lots, 0, sizeof lots);
    lots[0] = 0x02; // a frame of 598 bytes
    lots[1] = 0x56;
    deliver(c, lots, sizeof lots, 100);
    router(ROUTER_ANSWERS, 4096, 0);
    size_t at = 0;
    expect_answer(c, &at, 0x4444, 0);
    advance_ms(1);
    expect_closed(c);
}

// The same in one segment with the query: the query, already whole, is
// still answered before the connection closes.
static void test_too_much_with_query(void)
{
    reset();
    uint8_t seg[300 + 600];
    const size_t n = framed_query(seg, 0x5555, "www.example.org");
    memset(seg + n, 0, 600);
    seg[n] = 0x02; // a frame of 598 bytes
    seg[n + 1] = 0x56;
    struct tcp_pcb *c = connect_client();
    deliver(c, seg, n + 600, n + 600);
    router(ROUTER_ANSWERS, 4096, 0);
    size_t at = 0;
    expect_answer(c, &at, 0x5555, 0);
    advance_ms(1);
    expect_closed(c);
}

// lwIP out of memory with nothing in flight: no sent callback comes, and
// the next poll sends the answer.
static void test_write_out_of_memory(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0x6666, "www.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    g_answer_fails = true;
    router(ROUTER_ANSWERS, 4096, 0);
    assert(c->out_len == 0 && g_write_fails == 0);
    advance_ms(1);
    size_t at = 0;
    expect_answer(c, &at, 0x6666, 0);
}

// The same for the query to the router: the next poll sends it, once.
static void test_query_out_of_memory(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0x7777, "www.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    g_query_fails = true;
    router(ROUTER_ANSWERS, 4096, 0); // asserts exactly one query
    size_t at = 0;
    expect_answer(c, &at, 0x7777, 0);
}

// Bytes from the router before the whole query was queued cannot be its
// reply: SERVFAIL, and the router connection closes.
static void test_router_bytes_too_early(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0x8888, "www.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    struct tcp_pcb *r = g_router;
    g_write_fails = 1;
    returned(r, r->connected(r->arg, r, ERR_OK));
    assert(r->out_len == 0);
    const uint8_t junk[] = {0, 1, 2};
    deliver(r, junk, sizeof junk, sizeof junk);
    assert(r->aborted || r->closed);
    size_t at = 0;
    expect_answer(c, &at, 0x8888, DNS_PROTOCOL_RCODE_SERVFAIL);
}

// An answer bigger than lwIP's room goes out as room comes back; a client
// that stops taking it is cut off after WRITE_MS.
static void test_slow_client(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0x3333, "www.example.org");
    g_sndbuf = 100;
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    g_sndbuf = 11680u;
    router(ROUTER_ANSWERS, 4096, 3000);
    assert(c->out_len == 100);
    for (int i = 0; i < 100 && c->unacked; ++i) {
        ack(c);
    }
    size_t at = 0;
    expect_answer(c, &at, 0x3333, 0);
    alive(c);

    reset();
    g_sndbuf = 100;
    c = connect_client();
    deliver(c, f, n, n);
    g_sndbuf = 11680u;
    router(ROUTER_ANSWERS, 4096, 3000);
    advance_ms(10100); // WRITE_MS, never acknowledged
    assert(c->aborted);
}

// lwIP drops the client (a reset): the router connection goes too, and the
// next client is served.
static void test_client_reset(void)
{
    reset();
    uint8_t f[300];
    const size_t n = framed_query(f, 0x2468, "www.example.org");
    struct tcp_pcb *c = connect_client();
    deliver(c, f, n, n);
    struct tcp_pcb *r = g_router;
    c->aborted = true; // lwIP frees it, then tells us
    c->errf(c->arg, ERR_RST);
    assert(r->aborted);
    struct tcp_pcb *d = connect_client();
    alive(d);
    deliver(d, f, n, n);
    router(ROUTER_ANSWERS, 4096, 0);
    size_t at = 0;
    expect_answer(d, &at, 0x2468, 0);
}

static void test_bad_query(void)
{
    reset();
    const uint8_t f[] = {0, 3, 1, 2, 3}; // shorter than a DNS header
    struct tcp_pcb *c = connect_client();
    deliver(c, f, sizeof f, sizeof f);
    assert(c->aborted && c->out_len == 0);
    // An empty frame too.
    c = connect_client();
    const uint8_t empty[] = {0, 0};
    deliver(c, empty, sizeof empty, 1);
    assert(c->aborted);
}

static void test_idle_client(void)
{
    reset();
    struct tcp_pcb *c = connect_client();
    advance_ms(2100);
    expect_closed(c);
}

int main(void)
{
    make_list();
    dns_tcp_start();
    assert(g_listen && g_listen->port == 53);
    test_one_query();
    test_two_queries_in_one_segment();
    test_order_with_local_answers();
    test_any_cut();
    test_client_done_after_asking();
    test_client_done_with_nothing_asked();
    test_router_failures();
    test_no_router();
    test_one_client_at_a_time();
    test_too_much_while_busy();
    test_too_much_with_query();
    test_write_out_of_memory();
    test_query_out_of_memory();
    test_router_bytes_too_early();
    test_slow_client();
    test_client_reset();
    test_bad_query();
    test_idle_client();
    for (size_t i = 0; i < g_count; ++i) {
        free(g_all[i]);
    }
    free(g_all);
    free(s_copy);
    puts("dns_tcp: ok");
    return 0;
}
