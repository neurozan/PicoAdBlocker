// One state machine, driven by lwIP callbacks and dns_tcp_poll():
//
//   READ     reading a length-prefixed query from the client
//   CONNECT  connecting to the router
//   SEND     sending it the query (again on each poll if lwIP had no room)
//   REPLY    reading its reply
//   DOT_WAIT, DOT_REPLY  the same three over TLS, where dot.c has the
//            connection: not yet sent, and sent
//   WRITE    sending the answer; then READ again
//
// A connection carries its queries one after another, answered in order:
// glibc, for one, sends A and AAAA together on one connection and waits
// for both. Bytes that come while a query is being answered wait in a
// small buffer (queries are short; if they do not fit, the connection
// closes after the answer under way, and the client asks again). The
// connection closes when the client closes it, or IDLE_MS after an answer.
// One client at a time.
//
// One 64 KiB frame buffer holds the query, then the reply. Everything is
// copied into lwIP when written, so the buffer is free again at once.
#include "dns_tcp.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "dns_engine.h"
#include "dns_server.h"
#include "dot.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "uptime.h"

#define DNS_PORT 53
#define FRAME_MAX (2u + 65535u)
#define IDLE_MS 2000u          // to receive a whole query, or the next
#define WRITE_MS 10000u        // to send an answer

typedef enum {
    T_IDLE,
    T_READ,
    T_CONNECT,
    T_SEND,
    T_REPLY,
    T_DOT_WAIT,
    T_DOT_REPLY,
    T_WRITE,
} state_t;

static uint8_t s_frame[FRAME_MAX];
static uint8_t s_next[512]; // client bytes that came while busy
static size_t s_next_len;   // > sizeof s_next: some did not fit
static state_t s_state;
static struct tcp_pcb *s_client;
static struct tcp_pcb *s_up;
static size_t s_have;       // bytes in s_frame (query or reply)
static size_t s_out;        // bytes to send from s_frame
static size_t s_sent;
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

static bool forwarding(void)
{
    return s_state == T_CONNECT || s_state == T_SEND || s_state == T_REPLY;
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

static bool whole(void)
{
    return s_have >= 2 && s_have == frame_len();
}

// Copies bytes into the frame, up to the end of one message. Returns how
// many it took.
static size_t take(const uint8_t *data, size_t len)
{
    size_t used = 0;
    while (used < len && !whole()) {
        const size_t want = s_have < 2 ? 2 : frame_len();
        size_t n = want - s_have;
        if (n > len - used) {
            n = len - used;
        }
        memcpy(s_frame + s_have, data + used, n);
        s_have += n;
        used += n;
    }
    return used;
}

static void pump_client(void)
{
    if (pump(s_client)) {
        // The answer is queued: lwIP sends it. Wait for the next query;
        // dns_tcp_poll() takes one that is already waiting.
        s_state = T_READ;
        s_have = 0;
        s_deadline = uptime_ms() + IDLE_MS;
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
    if (p) {
        tcp_recved(pcb, p->tot_len);
    }
    // Closed before the whole reply, or bytes before the whole query was
    // queued (no reply can come before it): no answer from the router.
    if (!p || s_state != T_REPLY) {
        if (p) {
            pbuf_free(p);
        }
        ++dns_engine_stats()->errors;
        answer_servfail();
        return cb_end();
    }
    // Anything after the reply is ignored.
    for (const struct pbuf *q = p; q; q = q->next) {
        take(q->payload, q->len);
    }
    pbuf_free(p);
    if (whole()) {
        reply_received();
    }
    return cb_end();
}

// Queues what lwIP takes of the query; once all of it is, the reply goes
// into the frame.
static void send_query(void)
{
    if (pump(s_up)) {
        s_state = T_REPLY;
        s_have = 0;
        ++dns_engine_stats()->forwarded;
    }
}

static err_t on_up_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)arg;
    (void)len;
    cb_begin(pcb);
    if (s_state == T_SEND) {
        send_query();
    }
    return cb_end();
}

static err_t on_up_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    (void)err;
    cb_begin(pcb);
    s_state = T_SEND;
    send_query();
    return cb_end();
}

static void on_up_err(void *arg, err_t err)
{
    (void)arg;
    (void)err;
    s_up = NULL; // lwIP has freed it
    if (forwarding()) {
        ++dns_engine_stats()->errors;
        answer_servfail();
    }
}

static void forward(const dns_plan_t *plan, size_t len)
{
    const bool dot = DNS_OVER_TLS && !plan->local_name;
    const uint16_t id = dns_server_new_id(dot);
    dns_protocol_write_u16(s_frame + 2, id);
    s_query = dns_engine_forwarded(plan, s_frame + 2, id);
    s_deadline = uptime_ms() + DNS_TIMEOUT_MS; // for all the steps
    if (dot) {
        s_state = T_DOT_WAIT;
        if (dot_wanted()) {
            ++dns_engine_stats()->forwarded;
        } else {
            dns_tcp_dot_fail();
        }
        return;
    }
    s_state = T_CONNECT;
    s_out = 2u + len;
    s_sent = 0;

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

size_t dns_tcp_dot_next(uint8_t *msg)
{
    if (s_state != T_DOT_WAIT) {
        return 0;
    }
    s_state = T_DOT_REPLY;
    return dns_engine_query(msg, &s_query);
}

bool dns_tcp_dot_id(uint16_t id)
{
    return (s_state == T_DOT_WAIT || s_state == T_DOT_REPLY) &&
           s_query.upstream_id == id;
}

bool dns_tcp_dot_reply(uint16_t id, const uint8_t *msg, size_t len, size_t at,
                       size_t total)
{
    if (s_state != T_DOT_REPLY || !dns_tcp_dot_id(id)) {
        return false;
    }
    if (at == 0) {
        dns_protocol_write_u16(s_frame, (uint16_t)total);
        s_have = 2;
    }
    take(msg, len);
    if (whole()) {
        reply_received();
    }
    return true;
}

bool dns_tcp_dot_unsend(void)
{
    if (s_state == T_DOT_REPLY) {
        s_state = T_DOT_WAIT;
    }
    return s_state == T_DOT_WAIT;
}

void dns_tcp_dot_fail(void)
{
    if (s_state == T_DOT_WAIT) {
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

// Keeps client bytes for later, in order.
static void keep(const uint8_t *data, size_t len)
{
    if (s_next_len + len > sizeof s_next) {
        s_next_len = sizeof s_next + 1u; // lost: close after this answer
    } else {
        memcpy(s_next + s_next_len, data, len);
        s_next_len += len;
    }
}

// Takes the next query from the waiting bytes when one is wanted, and
// answers it once whole. After bytes were lost, a query already whole is
// still answered; then the connection closes.
static void serve(void)
{
    if (s_state != T_READ) {
        return;
    }
    const bool lost = s_next_len > sizeof s_next;
    if (!lost) {
        const size_t used = take(s_next, s_next_len);
        memmove(s_next, s_next + used, s_next_len - used);
        s_next_len -= used;
    }
    if (whole()) {
        query_received(); // one shorter than a header is dropped there
    } else if (lost) {
        end_session(true);
    }
}

static err_t on_client_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                            err_t err)
{
    (void)arg;
    (void)err;
    cb_begin(pcb);
    if (!p) {
        // The client is done. With nothing left to answer, close; else the
        // answers still go out, and IDLE_MS after the last, our FIN.
        if (s_state == T_READ && s_next_len == 0) {
            end_session(true);
        }
        return cb_end();
    }
    tcp_recved(pcb, p->tot_len);
    for (const struct pbuf *q = p; q; q = q->next) {
        const uint8_t *data = q->payload;
        size_t len = q->len;
        // Straight into the frame when a query is wanted and none waits.
        if (s_state == T_READ && s_next_len == 0 && !whole()) {
            const size_t used = take(data, len);
            data += used;
            len -= used;
        }
        if (len > 0) {
            keep(data, len);
        }
    }
    pbuf_free(p);
    serve();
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
    s_next_len = 0;
    s_deadline = uptime_ms() + IDLE_MS;
    tcp_nagle_disable(pcb);
    tcp_recv(pcb, on_client_recv);
    tcp_sent(pcb, on_client_sent);
    tcp_err(pcb, on_client_err);
    return ERR_OK;
}

void dns_tcp_poll(uint32_t now)
{
    // lwIP may have refused the rest for lack of memory with nothing in
    // flight; then no sent callback would come to continue.
    if (s_state == T_SEND) {
        send_query();
    } else if (s_state == T_WRITE) {
        pump_client();
    }
    serve(); // a query that came while the last one was answered
    if (s_state == T_IDLE || (int32_t)(now - s_deadline) < 0) {
        return;
    }
    switch (s_state) {
    case T_READ: // no query, or one that never completed
        end_session(true);
        break;
    case T_CONNECT:
    case T_SEND:
    case T_REPLY:
    case T_DOT_WAIT:
    case T_DOT_REPLY: {
        const bool dot_sent = s_state == T_DOT_REPLY;
        const uint32_t asked = s_deadline - DNS_TIMEOUT_MS;
        ++dns_engine_stats()->timeouts;
        answer_servfail();
        if (dot_sent) {
            dot_timed_out(asked, now);
        }
        break;
    }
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
