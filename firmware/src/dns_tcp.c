// One state machine, driven by lwIP callbacks and dns_tcp_poll():
//
//   READ     reading a length-prefixed query from the client
//   FORWARD  sending it to the router and reading the reply
//   WRITE    sending the answer; then closing
//
// One query per connection: anything the client sends after it is ignored,
// and the connection closes once the answer is out. Clients use TCP after a
// truncated UDP answer, one query at a time; one that sends more must ask
// again on a new connection, which RFC 7766 requires it to handle.
//
// One 64 KiB frame buffer holds the query, then the reply. Everything is
// copied into lwIP when written, so the buffer is free again at once.
#include "dns_tcp.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "dns_engine.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "pico/rand.h"
#include "uptime.h"

#define DNS_PORT 53
#define FRAME_MAX (2u + 65535u)
#define IDLE_MS 2000u          // to receive a whole query
#define UPSTREAM_MS 2500u      // for the router to answer
#define WRITE_MS 10000u        // to send an answer

typedef enum { T_IDLE, T_READ, T_FORWARD, T_WRITE } state_t;

static uint8_t s_frame[FRAME_MAX];
static state_t s_state;
static struct tcp_pcb *s_client;
static struct tcp_pcb *s_up;
static size_t s_have;       // bytes in s_frame (query or reply)
static size_t s_out;        // bytes to send from s_frame
static size_t s_sent;
static bool s_up_written;
static uint32_t s_deadline;
static dns_forwarded_t s_query;
// A callback must return ERR_ABRT if, and only if, its own pcb was aborted
// during it. Other pcbs may be aborted on the way (the router connection
// from a client callback, or the reverse), so track the callback's pcb.
static struct tcp_pcb *s_cb_pcb;
static bool s_cb_aborted;

static size_t frame_len(void)
{
    return s_have >= 2 ? 2u + dns_protocol_read_u16(s_frame) : 0;
}

static void forget(struct tcp_pcb *pcb)
{
    tcp_arg(pcb, NULL);
    tcp_recv(pcb, NULL);
    tcp_sent(pcb, NULL);
    tcp_err(pcb, NULL);
}

static void drop(struct tcp_pcb **pcb, bool graceful)
{
    if (!*pcb) {
        return;
    }
    struct tcp_pcb *p = *pcb;
    *pcb = NULL;
    forget(p);
    if (!graceful || tcp_close(p) != ERR_OK) {
        tcp_abort(p);
        if (p == s_cb_pcb) {
            s_cb_aborted = true;
        }
    }
}

static void cb_begin(struct tcp_pcb *pcb)
{
    s_cb_pcb = pcb;
    s_cb_aborted = false;
}

static err_t cb_end(void)
{
    const bool aborted = s_cb_aborted;
    s_cb_pcb = NULL;
    s_cb_aborted = false;
    return aborted ? ERR_ABRT : ERR_OK;
}

static void end_session(bool graceful)
{
    drop(&s_up, false);
    drop(&s_client, graceful);
    s_state = T_IDLE;
}

// Queues as much of s_frame[s_sent..s_out) on pcb as lwIP takes now.
static bool pump(struct tcp_pcb *pcb)
{
    while (s_sent < s_out) {
        size_t n = s_out - s_sent;
        const size_t room = tcp_sndbuf(pcb);
        if (n > room) {
            n = room;
        }
        if (n == 0 || tcp_write(pcb, s_frame + s_sent, (u16_t)n,
                                TCP_WRITE_FLAG_COPY) != ERR_OK) {
            break;
        }
        s_sent += n;
    }
    tcp_output(pcb);
    return s_sent == s_out;
}

// Copies the bytes of p into the frame, up to the end of one message; any
// further bytes are ignored. Returns true once the message is complete.
static bool take(const struct pbuf *p)
{
    size_t off = 0;
    size_t want = s_have < 2 ? 2 : frame_len();
    while (off < p->tot_len && s_have < want) {
        const size_t n = want - s_have < p->tot_len - off
            ? want - s_have : p->tot_len - off;
        pbuf_copy_partial(p, s_frame + s_have, (u16_t)n, (u16_t)off);
        s_have += n;
        off += n;
        want = s_have < 2 ? 2 : frame_len();
    }
    return s_have >= 2 && s_have == frame_len();
}

static void pump_client(void)
{
    if (pump(s_client)) {
        end_session(true); // the answer is queued: lwIP sends it, then FIN
    } // else on_client_sent continues
}

static void write_answer(size_t len)
{
    dns_protocol_write_u16(s_frame, (uint16_t)len);
    s_out = 2u + len;
    s_sent = 0;
    s_state = T_WRITE;
    s_deadline = uptime_ms() + WRITE_MS;
    pump_client();
}

static void answer_servfail(void)
{
    drop(&s_up, false);
    write_answer(dns_engine_servfail(s_frame + 2, FRAME_MAX - 2, &s_query));
}

static void reply_received(void)
{
    const size_t len = frame_len() - 2u;
    drop(&s_up, true);
    // TC=1 over TCP leaves the client no way to retry and would skip the
    // CNAME check, so it is never relayed.
    size_t out = 0;
    const dns_reply_t result =
        len < DNS_PROTOCOL_HEADER_SIZE ||
                (dns_protocol_read_u16(s_frame + 4) & DNS_PROTOCOL_FLAG_TC)
            ? DNS_REPLY_REJECTED
            : dns_engine_reply(s_frame + 2, FRAME_MAX - 2, len, &s_query,
                               false, uptime_s(),
                               &out);
    if (result == DNS_REPLY_PASS || result == DNS_REPLY_BLOCKED) {
        write_answer(out);
    } else {
        ++dns_engine_stats()->rejected_upstream;
        answer_servfail();
    }
}

static err_t on_up_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                        err_t err)
{
    (void)arg;
    (void)err;
    cb_begin(pcb);
    if (!p) {
        ++dns_engine_stats()->errors; // closed before the whole reply
        answer_servfail();
        return cb_end();
    }
    tcp_recved(pcb, p->tot_len);
    // The router answers only after the whole query was queued.
    const bool complete = take(p);
    pbuf_free(p);
    if (complete) {
        reply_received();
    }
    return cb_end();
}

static err_t on_up_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)arg;
    (void)len;
    cb_begin(pcb);
    if (!s_up_written && pump(pcb)) {
        s_up_written = true;
        s_have = 0; // the reply goes into the frame now
        ++dns_engine_stats()->forwarded;
    }
    return cb_end();
}

static err_t on_up_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)err;
    return on_up_sent(arg, pcb, 0);
}

static void on_up_err(void *arg, err_t err)
{
    (void)arg;
    (void)err;
    s_up = NULL; // lwIP has freed it
    if (s_state == T_FORWARD) {
        ++dns_engine_stats()->errors;
        answer_servfail();
    }
}

static void forward(const dns_plan_t *plan, size_t len)
{
    const uint16_t id = (uint16_t)get_rand_32();
    dns_protocol_write_u16(s_frame + 2, id);
    s_query = dns_engine_forwarded(plan, s_frame + 2, id);
    s_state = T_FORWARD;
    s_deadline = uptime_ms() + UPSTREAM_MS;
    s_out = 2u + len;
    s_sent = 0;
    s_up_written = false;

    ip_addr_t router;
    if (netif_default && !ip4_addr_isany(netif_ip4_gw(netif_default))) {
        ip_addr_copy_from_ip4(router, *netif_ip4_gw(netif_default));
        s_up = tcp_new_ip_type(IPADDR_TYPE_V4);
    }
    if (!s_up) {
        ++dns_engine_stats()->errors;
        answer_servfail();
        return;
    }
    tcp_nagle_disable(s_up);
    tcp_recv(s_up, on_up_recv);
    tcp_sent(s_up, on_up_sent);
    tcp_err(s_up, on_up_err);
    if (tcp_connect(s_up, &router, DNS_PORT, on_up_connected) != ERR_OK) {
        ++dns_engine_stats()->errors;
        answer_servfail();
    }
}

static void query_received(void)
{
    const size_t len = frame_len() - 2u;
    dns_plan_t plan;
    switch (dns_engine_plan(s_frame + 2, len, true,
                            uptime_s(), &plan)) {
    case DNS_DROP:
        end_session(false);
        return;
    case DNS_LOCAL: {
        const size_t out =
            dns_engine_local_reply(s_frame + 2, FRAME_MAX - 2, len, &plan);
        if (out) {
            write_answer(out);
        } else {
            end_session(false);
        }
        return;
    }
    case DNS_FORWARD:
        forward(&plan, len);
        return;
    }
}

static err_t on_client_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                            err_t err)
{
    (void)arg;
    (void)err;
    cb_begin(pcb);
    if (!p) {
        // Closed before the whole query came: nothing to answer. Later, the
        // answer still goes out, then our FIN.
        if (s_state == T_READ) {
            end_session(true);
        }
        return cb_end();
    }
    tcp_recved(pcb, p->tot_len);
    const bool complete = s_state == T_READ && take(p);
    pbuf_free(p);
    if (complete) {
        query_received(); // one shorter than a header is dropped there
    }
    return cb_end();
}

static err_t on_client_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)arg;
    (void)len;
    cb_begin(pcb);
    if (s_state == T_WRITE) {
        pump_client();
    }
    return cb_end();
}

static void on_client_err(void *arg, err_t err)
{
    (void)arg;
    (void)err;
    s_client = NULL; // lwIP has freed it
    end_session(false);
}

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK || !pcb) {
        return ERR_VAL;
    }
    if (s_client) {
        tcp_abort(pcb); // one client at a time
        return ERR_ABRT;
    }
    s_client = pcb;
    s_state = T_READ;
    s_have = 0;
    s_deadline = uptime_ms() + IDLE_MS;
    tcp_nagle_disable(pcb);
    tcp_recv(pcb, on_client_recv);
    tcp_sent(pcb, on_client_sent);
    tcp_err(pcb, on_client_err);
    return ERR_OK;
}

void dns_tcp_poll(uint32_t now)
{
    if (s_state == T_IDLE || (int32_t)(now - s_deadline) < 0) {
        return;
    }
    switch (s_state) {
    case T_READ: // a query that never completed
        end_session(true);
        break;
    case T_FORWARD:
        ++dns_engine_stats()->timeouts;
        answer_servfail();
        break;
    case T_WRITE: // the client does not take the answer
        ++dns_engine_stats()->errors;
        end_session(false);
        break;
    case T_IDLE:
        break;
    }
}

void dns_tcp_start(void)
{
    // Only at boot, with lwIP's pools still empty: this does not fail.
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    tcp_bind(pcb, IP_ANY_TYPE, DNS_PORT);
    tcp_accept(tcp_listen_with_backlog(pcb, 1), on_accept);
}
