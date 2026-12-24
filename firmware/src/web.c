#include "web.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "dns_engine.h"
#include "dot.h"
#include "flash_store.h"
#include "http_response.h"
#include "lwip/tcp.h"
#include "net.h"
#include "pico/cyw43_arch.h"
#include "pico/multicore.h"
#include "secrets.h"
#include "updater.h"
#include "uptime.h"

#define WEB_PORT 80
#define HEAD_MAX 2048u      // of the request; the rest is not read
#define TIMEOUT_POLLS 10u   // lwIP polls every 0.5 s: 5 s in all

// The stack: 8 KiB, both scratch banks, with a guard at the bottom set in
// main(). The deepest call is a certificate check of the list download,
// inside lwIP inside the Wi-Fi driver; the page shows how deep the stack
// has been, from a pattern web_start() leaves in the part not yet used.
extern uint8_t __StackLimit[], __StackTop[], __bss_end__[];
#define STACK_PATTERN 0xA5u
#define STACK_SKIP 64u // the guard and a margin

static struct tcp_pcb *s_conn;
static char s_head[HEAD_MAX];
static size_t s_head_len;
static char s_out[8192]; // the whole response
static size_t s_len;     // 0 until the response is ready
static size_t s_sent;
static unsigned s_polls; // of this connection

// ---- the page ------------------------------------------------------------

typedef struct {
    char *buf;
    size_t cap, len;
} text_t;

// Appends a line; one that does not fit is left out, and so is the rest.
static bool add(text_t *t, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(t->buf + t->len, t->cap - t->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= t->cap - t->len) {
        t->buf[t->len] = '\0';
        t->cap = t->len; // full
        return false;
    }
    t->len += (size_t)n;
    return true;
}

// "45s", "12m", "3h 5m", "2d 4h".
static const char *duration(char *out, size_t cap, uint32_t s)
{
    if (s < 60u) {
        snprintf(out, cap, "%us", (unsigned)s);
    } else if (s < 3600u) {
        snprintf(out, cap, "%um", (unsigned)(s / 60u));
    } else if (s < 86400u) {
        snprintf(out, cap, "%uh %um", (unsigned)(s / 3600u),
                 (unsigned)(s / 60u % 60u));
    } else {
        snprintf(out, cap, "%ud %uh", (unsigned)(s / 86400u),
                 (unsigned)(s / 3600u % 24u));
    }
    return out;
}

static void add_update(text_t *t, uint32_t now)
{
    const updater_status_t u = updater_status();
    char a[16];
    switch (u.state) {
    case UPDATE_ERASING:
        add(t, "Update      running: erasing the other copy\n");
        return;
    case UPDATE_DOWNLOADING:
        add(t, "Update      running: downloading, %lu names so far\n",
            (unsigned long)u.names);
        return;
    case UPDATE_WAITING:
        break;
    }
    if (!u.result) {
        add(t, "Update      none yet since boot\n");
        return;
    }
    if (u.ok) {
        add(t, "Update      ok %s ago", duration(a, sizeof a, now - u.at_s));
        if (u.dropped) {
            add(t, ", %lu names did not fit", (unsigned long)u.dropped);
        }
        add(t, "\n");
    } else {
        add(t, "Update      failed %s ago: %s\n",
            duration(a, sizeof a, now - u.at_s), u.result);
    }
    add(t, "            next in %s\n",
        duration(a, sizeof a, u.next_s > now ? u.next_s - now : 0));
}

static void add_page(text_t *t)
{
    const uint32_t now = uptime_s();
    char a[16], b[16];

    add(t, "PicoAdBlocker %s, up %s\n\n", PICOADBLOCKER_VERSION,
        duration(a, sizeof a, now));

    const uint32_t left = dns_engine_pause_left(now);
    if (!flash_store_has_list()) {
        add(t, "Protection  off: no list yet\n");
    } else if (left == 0) {
        add(t, "Protection  on\n");
    } else {
        add(t, "Protection  paused, %s left (BOOTSEL resumes)\n",
            duration(a, sizeof a, left));
    }
    const uint64_t v = flash_store_version(); // 202612141130
    add(t, "List        %s, version %04u.%04u.%04u, %lu names\n", LIST_NAME,
        (unsigned)(v / 100000000u), (unsigned)(v / 10000u % 10000u),
        (unsigned)(v % 10000u), (unsigned long)flash_store_domains());
    add_update(t, now);

    const dns_stats_t *s = dns_engine_stats();
    add(t, "DNS         %lu queries, %lu blocked, %lu forwarded, "
           "%lu replies, %lu timeouts, %lu rejected, %lu errors\n",
        (unsigned long)s->queries, (unsigned long)s->blocked,
        (unsigned long)s->forwarded, (unsigned long)s->replies,
        (unsigned long)s->timeouts, (unsigned long)s->rejected_upstream,
        (unsigned long)s->errors);

    const dot_status_t dot = dot_status();
    if (DNS_OVER_TLS) {
        static const char *const servers[] = {DOT_SERVER_IPS};
        add(t, "Resolver    %s at %s, %s, %lu handshakes (last %lu ms), "
               "%lu failed\n",
            DOT_SERVER_NAME, servers[dot.server],
            dot.connected ? "connected" : "idle",
            (unsigned long)dot.handshakes, (unsigned long)dot.handshake_ms,
            (unsigned long)dot.failures);
    } else {
        add(t, "Resolver    the router\n");
    }

    struct netif *nif = &cyw43_state.netif[CYW43_ITF_STA];
    add(t, "Wi-Fi       \"%s\" %ld dBm, %s, router %s\n", WIFI_SSID,
        (long)net_rssi(), ip4addr_ntoa_r(netif_ip4_addr(nif), a, sizeof a),
        ip4addr_ntoa_r(netif_ip4_gw(nif), b, sizeof b));

    const uint8_t *low = __StackLimit + STACK_SKIP;
    while (*low == STACK_PATTERN) {
        ++low;
    }
    add(t, "Stack       at most %u of %u bytes used, core 1 %u of %u\n",
        (unsigned)(__StackTop - low), (unsigned)(__StackTop - __StackLimit),
        dot.stack_used, dot.stack_size);
    // How far malloc() has grown it. sbrk(0) writes its pointer back, so core
    // 1, which may be growing the heap, is stopped meanwhile.
    multicore_lockout_start_blocking();
    const uint8_t *heap_top = sbrk(0);
    multicore_lockout_end_blocking();
    add(t, "Heap        at most %u of %u bytes used\n\n",
        (unsigned)(heap_top - __bss_end__),
        (unsigned)(__StackLimit - __bss_end__));

    add(t, "Recently blocked, newest first\n");
    const dns_blocked_t *e = dns_engine_recent(0);
    if (!e) {
        add(t, "nothing yet\n");
    }
    for (size_t i = 0; e; e = dns_engine_recent(++i)) {
        if (!add(t, "%s  %lux, %s ago%s%s\n", e->domain,
                 (unsigned long)e->hits,
                 duration(a, sizeof a, now - e->last_seen_s),
                 e->cname[0] ? ", via CNAME " : "", e->cname)) {
            break; // the page is full
        }
    }
}

// ---- HTTP ----------------------------------------------------------------

// True if the request names the board's own address as its Host. HTTP/1.1
// requires a Host; one past HEAD_MAX is not seen, so it counts as none.
static bool host_ok(const char *ip)
{
    const char *v;
    size_t n;
    return http_header(s_head, s_head_len, "host", &v, &n) &&
           n == strlen(ip) && memcmp(v, ip, n) == 0;
}

static void make_response(void)
{
    char ip[16];
    ip4addr_ntoa_r(netif_ip4_addr(&cyw43_state.netif[CYW43_ITF_STA]), ip,
                   sizeof ip);
    const bool ok = host_ok(ip);
    text_t t = {s_out, sizeof s_out, 0};
    add(&t, "HTTP/1.1 %s\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n",
        ok ? "200 OK" : "403 Forbidden");
    if (ok) {
        add_page(&t);
    } else {
        add(&t, "Open http://%s/\n", ip);
    }
    s_len = t.len;
}

static void forget(struct tcp_pcb *pcb)
{
    tcp_recv(pcb, NULL);
    tcp_sent(pcb, NULL);
    tcp_err(pcb, NULL);
    tcp_poll(pcb, NULL, 0);
}

// Ends the connection. Returns what the calling callback must return:
// ERR_ABRT if it had to abort `pcb`.
static err_t end(struct tcp_pcb *pcb, bool graceful)
{
    s_conn = NULL;
    forget(pcb);
    if (graceful && tcp_close(pcb) == ERR_OK) {
        return ERR_OK; // lwIP still sends what is queued, then FIN
    }
    tcp_abort(pcb);
    return ERR_ABRT;
}

// Queues as much of the response as lwIP takes; closes once it is all in.
static err_t pump(struct tcp_pcb *pcb)
{
    const size_t left = s_len - s_sent;
    size_t n = tcp_sndbuf(pcb);
    if (n > left) {
        n = left;
    }
    if (n > 0 && tcp_write(pcb, s_out + s_sent, (u16_t)n,
                           TCP_WRITE_FLAG_COPY) == ERR_OK) {
        s_sent += n;
        tcp_output(pcb);
    }
    return s_sent == s_len ? end(pcb, true) : ERR_OK;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                     err_t err)
{
    (void)arg;
    (void)err;
    if (!p) {
        // The client is done sending. Without a request yet there is
        // nothing to answer; otherwise the response still goes out.
        return s_len == 0 ? end(pcb, true) : ERR_OK;
    }
    tcp_recved(pcb, p->tot_len);
    if (s_len == 0) {
        const size_t room = HEAD_MAX - s_head_len;
        const size_t n = p->tot_len < room ? p->tot_len : room;
        pbuf_copy_partial(p, s_head + s_head_len, (u16_t)n, 0);
        s_head_len += n;
        // A head longer than HEAD_MAX is answered as far as it was read.
        if (s_head_len == HEAD_MAX || http_head_end(s_head, s_head_len)) {
            make_response();
        }
    }
    pbuf_free(p);
    return s_len > 0 && s_sent < s_len ? pump(pcb) : ERR_OK;
}

static err_t on_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)arg;
    (void)len;
    return pump(pcb);
}

static err_t on_poll(void *arg, struct tcp_pcb *pcb)
{
    (void)arg;
    if (++s_polls >= TIMEOUT_POLLS) {
        return end(pcb, false); // too slow
    }
    // lwIP may have refused the rest for lack of memory with nothing in
    // flight; then no on_sent would come to continue.
    return s_len > 0 && s_sent < s_len ? pump(pcb) : ERR_OK;
}

static void on_err(void *arg, err_t err)
{
    (void)arg;
    (void)err;
    s_conn = NULL; // lwIP has freed it
}

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK || !pcb) {
        return ERR_VAL;
    }
    if (s_conn) {
        tcp_abort(pcb); // one at a time
        return ERR_ABRT;
    }
    s_conn = pcb;
    s_head_len = s_len = s_sent = 0;
    s_polls = 0;
    tcp_recv(pcb, on_recv);
    tcp_sent(pcb, on_sent);
    tcp_err(pcb, on_err);
    tcp_poll(pcb, on_poll, 1);
    return ERR_OK;
}

void web_start(void)
{
    // Called from main(), near the top of the stack.
    for (uint8_t *p = __StackLimit + STACK_SKIP;
         p < (uint8_t *)__builtin_frame_address(0) - 64; ++p) {
        *p = STACK_PATTERN;
    }

    // Only at boot, with lwIP's pools still empty: this does not fail.
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    tcp_bind(pcb, IP_ANY_TYPE, WEB_PORT);
    tcp_accept(tcp_listen_with_backlog(pcb, 1), on_accept);
}
