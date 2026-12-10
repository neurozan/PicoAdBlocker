#include "http.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "http_request.h"
#include "lwip/tcp.h"

#define HTTP_CONNECTIONS 2
#define HTTP_HEAD_MAX 1024
#define HTTP_POLL_INTERVAL 2 // lwIP polls every 2 * 500 ms
#define HTTP_IDLE_POLLS 10   // so a silent client is dropped after 10 s

typedef struct {
    struct tcp_pcb *pcb;
    size_t len;
    unsigned idle;
    bool replied;
    char head[HTTP_HEAD_MAX];
} conn_t;

static conn_t s_conns[HTTP_CONNECTIONS];
static char s_page[4096];
static http_render_fn s_render_status;

static void conn_free(conn_t *c)
{
    tcp_arg(c->pcb, NULL);
    tcp_recv(c->pcb, NULL);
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

static err_t reply(conn_t *c, const char *status, const char *type,
                   const char *body, size_t body_len)
{
    char head[160];
    const int n = snprintf(head, sizeof head,
                           "HTTP/1.1 %s\r\n"
                           "Content-Type: %s\r\n"
                           "Content-Length: %u\r\n"
                           "Cache-Control: no-store\r\n"
                           "Connection: close\r\n\r\n",
                           status, type, (unsigned)body_len);

    c->replied = true;
    if (n <= 0 || (size_t)n >= sizeof head ||
        tcp_sndbuf(c->pcb) < (size_t)n + body_len ||
        tcp_write(c->pcb, head, (u16_t)n,
                  TCP_WRITE_FLAG_COPY | TCP_WRITE_FLAG_MORE) != ERR_OK ||
        (body_len > 0 && tcp_write(c->pcb, body, (u16_t)body_len,
                                   TCP_WRITE_FLAG_COPY) != ERR_OK)) {
        return conn_abort(c);
    }
    tcp_output(c->pcb);
    conn_close(c);
    return ERR_OK;
}

static err_t reply_text(conn_t *c, const char *status)
{
    return reply(c, status, "text/plain; charset=utf-8", status,
                 strlen(status));
}

static err_t handle(conn_t *c)
{
    char path[128];
    switch (http_parse_request(c->head, c->len, path, sizeof path)) {
    case HTTP_REQ_INCOMPLETE:
        return c->len < sizeof c->head
            ? ERR_OK
            : reply_text(c, "431 Request Header Fields Too Large");
    case HTTP_REQ_BAD:
        return reply_text(c, "400 Bad Request");
    case HTTP_REQ_METHOD:
        return reply_text(c, "405 Method Not Allowed");
    case HTTP_REQ_GET:
        break;
    }

    if (strcmp(path, "/") == 0) {
        const size_t len = s_render_status(s_page, sizeof s_page);
        return len ? reply(c, "200 OK", "text/html; charset=utf-8", s_page,
                           len)
                   : reply_text(c, "500 Internal Server Error");
    }
    return reply_text(c, "404 Not Found");
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                     err_t err)
{
    conn_t *c = arg;
    (void)err;
    if (!p) {
        conn_close(c); // the client closed its side
        return ERR_OK;
    }
    tcp_recved(pcb, p->tot_len);
    if (!c->replied) {
        const size_t room = sizeof c->head - c->len;
        const size_t take = p->tot_len < room ? p->tot_len : room;
        pbuf_copy_partial(p, c->head + c->len, (u16_t)take, 0);
        c->len += take;
        c->idle = 0;
        pbuf_free(p);
        return handle(c);
    }
    pbuf_free(p);
    return ERR_OK;
}

static err_t on_poll(void *arg, struct tcp_pcb *pcb)
{
    conn_t *c = arg;
    (void)pcb;
    if (c->replied && conn_close(c)) {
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
            tcp_arg(pcb, c);
            tcp_recv(pcb, on_recv);
            tcp_err(pcb, on_err);
            tcp_poll(pcb, on_poll, HTTP_POLL_INTERVAL);
            return ERR_OK;
        }
    }
    tcp_abort(pcb); // all slots busy
    return ERR_ABRT;
}

void http_start(http_render_fn render_status)
{
    s_render_status = render_status;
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
