#include "http.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "http_request.h"
#include "lwip/netif.h"
#include "lwip/tcp.h"
#include "pico/time.h"
#include "web.h"

#define HTTP_CONNECTIONS 2
#define HTTP_REQUEST_MAX 2048u // head and form body
#define HTTP_RESPONSE_MAX 16384u
#define HTTP_POLL_INTERVAL 2 // lwIP polls every 2 * 500 ms
#define HTTP_IDLE_POLLS 10   // so a stalled client is dropped after 10 s

typedef struct {
    struct tcp_pcb *pcb;
    size_t len;
    unsigned idle;
    bool replied;
    size_t out_len;
    size_t out_sent;
    char in[HTTP_REQUEST_MAX];
    char out[HTTP_RESPONSE_MAX];
} conn_t;

static conn_t s_conns[HTTP_CONNECTIONS];
static void (*s_status)(status_info_t *info);

static void conn_free(conn_t *c)
{
    tcp_arg(c->pcb, NULL);
    tcp_recv(c->pcb, NULL);
    tcp_sent(c->pcb, NULL);
    tcp_err(c->pcb, NULL);
    tcp_poll(c->pcb, NULL, 0);
    c->pcb = NULL;
}

// Graceful close: lwIP still sends what was queued, then FIN. If it has no
// memory for that right now, the poll callback tries again until the idle
// limit, then aborts.
static bool conn_close(conn_t *c)
{
    if (tcp_close(c->pcb) != ERR_OK) {
        return false;
    }
    conn_free(c);
    return true;
}

static err_t conn_abort(conn_t *c)
{
    struct tcp_pcb *pcb = c->pcb;
    conn_free(c);
    tcp_abort(pcb);
    return ERR_ABRT;
}

// Queues as much of the response as lwIP takes now; the sent callback calls
// again as the client acknowledges. Closes once everything is queued.
static void pump(conn_t *c)
{
    while (c->out_sent < c->out_len) {
        size_t n = c->out_len - c->out_sent;
        const size_t room = tcp_sndbuf(c->pcb);
        if (n > room) {
            n = room;
        }
        if (n == 0 || tcp_write(c->pcb, c->out + c->out_sent, (u16_t)n,
                                TCP_WRITE_FLAG_COPY) != ERR_OK) {
            break; // no room yet
        }
        c->out_sent += n;
    }
    tcp_output(c->pcb);
    if (c->out_sent == c->out_len) {
        conn_close(c);
    }
}

static err_t respond(conn_t *c, http_req_t result, const http_request_t *req)
{
    char ip[16] = "";
    if (netif_default) {
        ip4addr_ntoa_r(netif_ip4_addr(netif_default), ip, sizeof ip);
    }
    const web_env_t env = {
        .local_ip = ip,
        .now_s = (uint32_t)(time_us_64() / 1000000u),
        .status = s_status,
    };
    c->replied = true;
    c->out_len = web_handle(result, req, &env, c->out, sizeof c->out);
    c->out_sent = 0;
    if (c->out_len == 0) {
        return conn_abort(c);
    }
    pump(c);
    return ERR_OK;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                     err_t err)
{
    conn_t *c = arg;
    (void)err;
    if (!p) {
        // The client closed its side. A reply still being sent finishes
        // first (lwIP can still send after the peer's FIN).
        if (!c->replied || c->out_sent == c->out_len) {
            conn_close(c);
        }
        return ERR_OK;
    }
    tcp_recved(pcb, p->tot_len);
    if (c->replied) {
        pbuf_free(p);
        return ERR_OK;
    }

    const size_t room = sizeof c->in - c->len;
    const size_t take = p->tot_len < room ? p->tot_len : room;
    pbuf_copy_partial(p, c->in + c->len, (u16_t)take, 0);
    c->len += take;
    c->idle = 0;
    pbuf_free(p);

    http_request_t req;
    const http_req_t result = http_parse_request(c->in, c->len, &req);
    if (result == HTTP_REQ_INCOMPLETE && c->len < sizeof c->in) {
        return ERR_OK;
    }
    return respond(c, result, &req);
}

static err_t on_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    conn_t *c = arg;
    (void)pcb;
    (void)len;
    c->idle = 0;
    pump(c);
    return ERR_OK;
}

static err_t on_poll(void *arg, struct tcp_pcb *pcb)
{
    conn_t *c = arg;
    (void)pcb;
    if (c->replied && c->out_sent == c->out_len && conn_close(c)) {
        return ERR_OK;
    }
    return ++c->idle >= HTTP_IDLE_POLLS ? conn_abort(c) : ERR_OK;
}

static void on_err(void *arg, err_t err)
{
    conn_t *c = arg;
    (void)err;
    c->pcb = NULL; // lwIP has already freed it
}

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK || !pcb) {
        return ERR_VAL;
    }
    for (size_t i = 0; i < HTTP_CONNECTIONS; ++i) {
        conn_t *c = &s_conns[i];
        if (!c->pcb) {
            c->pcb = pcb;
            c->len = 0;
            c->idle = 0;
            c->replied = false;
            c->out_len = c->out_sent = 0;
            tcp_arg(pcb, c);
            tcp_recv(pcb, on_recv);
            tcp_sent(pcb, on_sent);
            tcp_err(pcb, on_err);
            tcp_poll(pcb, on_poll, HTTP_POLL_INTERVAL);
            return ERR_OK;
        }
    }
    tcp_abort(pcb); // all slots busy
    return ERR_ABRT;
}

void http_start(void (*status)(status_info_t *info))
{
    s_status = status;
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    struct tcp_pcb *server = NULL;
    if (pcb && tcp_bind(pcb, IP_ANY_TYPE, 80) == ERR_OK) {
        server = tcp_listen_with_backlog(pcb, HTTP_CONNECTIONS);
    }
    if (!server) {
        printf("http: cannot listen on port 80\n");
        if (pcb) {
            tcp_close(pcb); // on failure lwIP leaves the pcb to us
        }
        return;
    }
    tcp_accept(server, on_accept);
}
