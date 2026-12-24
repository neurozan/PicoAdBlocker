// The board's DNS on the PC: dns_server.c, dns_tcp.c, dot.c, dot_tls.c and
// the engine, unchanged, on real sockets. This file plays the parts of the
// Pico SDK and of lwIP's raw API they use; core 1 is a thread. tests/
// test_dot.py starts it, and plays the clients, the router and the resolver.
//
//   board LIST PORT ROUTER_PORT RESOLVER1_PORT RESOLVER2_PORT
//
// Port 53 of the board is 127.0.0.1:PORT, the router 127.0.0.1:ROUTER_PORT,
// and the two addresses in config.h the other ports. "stats" on standard
// input prints the counters; its end ends the program.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "dns_engine.h"
#include "dns_server.h"
#include "dot.h"
#include "hardware/sync.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "mbedtls/platform_time.h"
#include "pico/cyw43_arch.h"
#include "pico/multicore.h"
#include "pico/rand.h"
#include "pico/time.h"
#include "uptime.h"

static int g_port, g_router_port, g_resolver[2];
static struct netif g_netif;
struct netif *netif_default = &g_netif;

// ---- the SDK ---------------------------------------------------------------

uint64_t time_us_64(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}

mbedtls_ms_time_t mbedtls_ms_time(void)
{
    return (mbedtls_ms_time_t)(time_us_64() / 1000u);
}

uint32_t get_rand_32(void)
{
    uint32_t r;
    assert(getrandom(&r, sizeof r, 0) == sizeof r);
    return r;
}

int mbedtls_hardware_poll(void *data, unsigned char *out, size_t len,
                          size_t *olen)
{
    (void)data;
    assert(getrandom(out, len, 0) == (ssize_t)len);
    *olen = len;
    return 0;
}

// Core 1's event register; core 0 sleeps in poll().
static int g_event = -1;

void __sev(void)
{
    const uint64_t one = 1;
    assert(write(g_event, &one, sizeof one) == sizeof one);
}

void __wfe(void)
{
    uint64_t count;
    while (read(g_event, &count, sizeof count) < 0) {
        assert(errno == EINTR);
    }
}

static int g_wake = -1; // core 0's semaphore

async_context_t *cyw43_arch_async_context(void)
{
    static async_context_t context;
    return &context;
}

bool async_context_add_when_pending_worker(async_context_t *context,
                                           async_when_pending_worker_t *w)
{
    (void)context;
    (void)w;
    return true;
}

void async_context_set_work_pending(async_context_t *context,
                                    async_when_pending_worker_t *w)
{
    (void)context;
    (void)w;
    const uint64_t one = 1;
    assert(write(g_wake, &one, sizeof one) == sizeof one);
}

static atomic_bool g_core1_ready;
static void (*g_entry)(void);

static void *core1(void *arg)
{
    (void)arg;
    g_entry();
    return NULL;
}

void multicore_launch_core1_with_stack(void (*entry)(void), uint32_t *stack,
                                       size_t size)
{
    (void)stack;
    (void)size;
    pthread_t t;
    g_entry = entry;
    assert(pthread_create(&t, NULL, core1, NULL) == 0);
}

void multicore_lockout_victim_init(void)
{
    g_core1_ready = true;
}

bool multicore_lockout_victim_is_initialized(unsigned core)
{
    return core == 1 && g_core1_ready;
}

// ---- pbufs -----------------------------------------------------------------

struct pbuf *pbuf_alloc(int layer, u16_t len, int type)
{
    (void)layer;
    (void)type;
    struct pbuf *p = malloc(sizeof *p + len);
    p->next = NULL;
    p->payload = p->mem;
    p->len = p->tot_len = len;
    return p;
}

u8_t pbuf_free(struct pbuf *p)
{
    while (p) {
        struct pbuf *next = p->next;
        free(p);
        p = next;
    }
    return 1;
}

u16_t pbuf_copy_partial(const struct pbuf *p, void *to, u16_t len, u16_t at)
{
    assert(!p->next && at == 0);
    len = len < p->len ? len : p->len;
    memcpy(to, p->payload, len);
    return len;
}

void pbuf_cat(struct pbuf *head, struct pbuf *tail)
{
    for (;; head = head->next) {
        head->tot_len = (u16_t)(head->tot_len + tail->tot_len);
        if (!head->next) {
            head->next = tail;
            return;
        }
    }
}

struct pbuf *pbuf_free_header(struct pbuf *p, u16_t n)
{
    while (n > 0 && p) {
        if (n >= p->len) {
            struct pbuf *next = p->next;
            n = (u16_t)(n - p->len);
            free(p);
            p = next;
        } else {
            p->payload = (uint8_t *)p->payload + n;
            p->len = (u16_t)(p->len - n);
            p->tot_len = (u16_t)(p->tot_len - n);
            n = 0;
        }
    }
    return p;
}

// ---- sockets ---------------------------------------------------------------

int ipaddr_aton(const char *text, ip_addr_t *addr)
{
    return inet_pton(AF_INET, text, &addr->addr) == 1;
}

static struct sockaddr_in local(int port)
{
    return (struct sockaddr_in){.sin_family = AF_INET,
                                .sin_port = htons((uint16_t)port),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
}

struct udp_pcb {
    int fd;
    bool upstream;
    udp_recv_fn recv;
};
static struct udp_pcb g_udp[2];
static int g_udp_count;

struct udp_pcb *udp_new_ip_type(u8_t type)
{
    (void)type;
    struct udp_pcb *p = &g_udp[g_udp_count++];
    p->fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    return p;
}

err_t udp_bind(struct udp_pcb *pcb, const ip_addr_t *addr, u16_t port)
{
    (void)addr;
    pcb->upstream = port != 53;
    const struct sockaddr_in a = local(pcb->upstream ? 0 : g_port);
    assert(bind(pcb->fd, (const struct sockaddr *)&a, sizeof a) == 0);
    return ERR_OK;
}

void udp_recv(struct udp_pcb *pcb, udp_recv_fn recv, void *arg)
{
    (void)arg;
    pcb->recv = recv;
}

err_t udp_sendto(struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr,
                 u16_t port)
{
    (void)addr;
    const struct sockaddr_in a = local(pcb->upstream ? g_router_port : port);
    return sendto(pcb->fd, p->payload, p->len, 0, (const struct sockaddr *)&a,
                  sizeof a) == p->len ? ERR_OK : ERR_MEM;
}

struct tcp_pcb {
    int fd;
    bool listening, connecting, ended;
    void *arg;
    tcp_recv_fn recv;
    tcp_sent_fn sent;
    tcp_err_fn err;
    tcp_connected_fn connected;
    tcp_accept_fn accept;
    size_t window;  // bytes the module has yet to take
    size_t unacked; // written since the last "sent"
};
#define PCBS 16
#define WINDOW 17520u
static struct tcp_pcb *g_tcp[PCBS];

static struct tcp_pcb *new_pcb(int fd)
{
    for (int i = 0; i < PCBS; ++i) {
        if (!g_tcp[i]) {
            g_tcp[i] = calloc(1, sizeof **g_tcp);
            g_tcp[i]->fd = fd;
            return g_tcp[i];
        }
    }
    abort();
}

struct tcp_pcb *tcp_new_ip_type(u8_t type)
{
    (void)type;
    return new_pcb(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0));
}

err_t tcp_bind(struct tcp_pcb *pcb, const ip_addr_t *addr, u16_t port)
{
    (void)addr;
    assert(port == 53);
    const int one = 1;
    setsockopt(pcb->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    const struct sockaddr_in a = local(g_port);
    assert(bind(pcb->fd, (const struct sockaddr *)&a, sizeof a) == 0);
    return ERR_OK;
}

struct tcp_pcb *tcp_listen_with_backlog(struct tcp_pcb *pcb, u8_t backlog)
{
    assert(listen(pcb->fd, backlog) == 0);
    pcb->listening = true;
    return pcb;
}

void tcp_accept(struct tcp_pcb *pcb, tcp_accept_fn fn) { pcb->accept = fn; }
void tcp_arg(struct tcp_pcb *pcb, void *arg) { pcb->arg = arg; }
void tcp_recv(struct tcp_pcb *pcb, tcp_recv_fn fn) { pcb->recv = fn; }
void tcp_sent(struct tcp_pcb *pcb, tcp_sent_fn fn) { pcb->sent = fn; }
void tcp_err(struct tcp_pcb *pcb, tcp_err_fn fn) { pcb->err = fn; }

err_t tcp_connect(struct tcp_pcb *pcb, const ip_addr_t *addr, u16_t port,
                  tcp_connected_fn connected)
{
    ip_addr_t first;
    ipaddr_aton("9.9.9.9", &first);
    const struct sockaddr_in a = local(
        port == 53 ? g_router_port : g_resolver[addr->addr != first.addr]);
    assert(port == 53 || port == 853);
    pcb->connected = connected;
    pcb->connecting = true;
    (void)connect(pcb->fd, (const struct sockaddr *)&a, sizeof a);
    return ERR_OK;
}

err_t tcp_write(struct tcp_pcb *pcb, const void *data, u16_t len, u8_t flags)
{
    (void)flags;
    assert(!pcb->ended && len <= tcp_sndbuf(pcb));
    // Now and then lwIP is out of memory.
    if (get_rand_32() % 64u == 0) {
        return ERR_MEM;
    }
    if (send(pcb->fd, data, len, MSG_NOSIGNAL) != len) {
        return ERR_MEM; // far below what the socket holds: only once reset
    }
    pcb->unacked += len;
    return ERR_OK;
}

err_t tcp_output(struct tcp_pcb *pcb) { (void)pcb; return ERR_OK; }

u16_t tcp_sndbuf(const struct tcp_pcb *pcb)
{
    return (u16_t)(11680u - pcb->unacked);
}

void tcp_recved(struct tcp_pcb *pcb, u16_t len)
{
    assert(len <= pcb->window);
    pcb->window -= len;
}

err_t tcp_close(struct tcp_pcb *pcb)
{
    assert(!pcb->ended);
    pcb->ended = true;
    return ERR_OK;
}

void tcp_abort(struct tcp_pcb *pcb)
{
    const struct linger reset = {1, 0};
    setsockopt(pcb->fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
    tcp_close(pcb);
    if (pcb->err) {
        pcb->err(pcb->arg, ERR_ABRT);
    }
}

// The callback's answer must say, exactly, whether it aborted its pcb.
static void check(const struct tcp_pcb *p, err_t r)
{
    assert(r == ERR_OK || (r == ERR_ABRT && p->ended));
}

static void tcp_turn(struct tcp_pcb *p, short events)
{
    if (p->listening) {
        const int fd = events ? accept4(p->fd, NULL, NULL, SOCK_NONBLOCK) : -1;
        if (fd >= 0) {
            struct tcp_pcb *c = new_pcb(fd);
            check(c, p->accept(p->arg, c, ERR_OK));
        }
        return;
    }
    if (p->connecting) {
        if (!events) {
            return;
        }
        int e = 0;
        socklen_t n = sizeof e;
        getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &e, &n);
        if (e) {
            p->ended = true;
            if (p->err) {
                p->err(p->arg, ERR_RST);
            }
            return;
        }
        p->connecting = false;
        check(p, p->connected(p->arg, p, ERR_OK));
    }
    if (!p->ended && p->unacked > 0) {
        const u16_t n = (u16_t)p->unacked;
        p->unacked = 0;
        if (p->sent) {
            check(p, p->sent(p->arg, p, n));
        }
    }
    if (p->ended || !(events & (POLLIN | POLLHUP | POLLERR)) || !p->recv) {
        return;
    }
    // Pieces of any size up to a segment, within the window.
    size_t want = 1u + get_rand_32() % 1460u;
    want = want < WINDOW - p->window ? want : WINDOW - p->window;
    if (want == 0) {
        return;
    }
    uint8_t data[1460];
    const ssize_t n = recv(p->fd, data, want, 0);
    if (n > 0) {
        struct pbuf *b = pbuf_alloc(PBUF_TRANSPORT, (u16_t)n, PBUF_RAM);
        memcpy(b->payload, data, (size_t)n);
        p->window += (size_t)n;
        check(p, p->recv(p->arg, p, b, ERR_OK));
    } else if (n == 0) {
        tcp_recv_fn recv_fn = p->recv;
        p->recv = NULL; // a FIN comes once
        check(p, recv_fn(p->arg, p, NULL, ERR_OK));
        if (!p->ended && !p->recv) {
            shutdown(p->fd, SHUT_RD);
        }
    } else if (errno != EAGAIN) {
        p->ended = true;
        if (p->err) {
            p->err(p->arg, ERR_RST);
        }
    }
}

// ---- the board -------------------------------------------------------------

static bool command(void)
{
    char line[64];
    const ssize_t n = read(0, line, sizeof line);
    if (n <= 0) {
        return false;
    }
    const dns_stats_t *s = dns_engine_stats();
    const dot_status_t d = dot_status();
    printf("queries=%u blocked=%u forwarded=%u replies=%u timeouts=%u "
           "rejected=%u errors=%u connected=%d server=%u handshakes=%u "
           "failures=%u\n",
           s->queries, s->blocked, s->forwarded, s->replies, s->timeouts,
           s->rejected_upstream, s->errors, d.connected, d.server,
           d.handshakes, d.failures);
    return true;
}

int main(int argc, char **argv)
{
    assert(argc == 6);
    setvbuf(stdout, NULL, _IOLBF, 0);
    static _Alignas(8) uint8_t list[4u << 20];
    FILE *f = fopen(argv[1], "rb");
    assert(f && fread(list, 1, sizeof list, f) > 0);
    fclose(f);
    dns_engine_set_list(list);
    g_port = atoi(argv[2]);
    g_router_port = atoi(argv[3]);
    g_resolver[0] = atoi(argv[4]);
    g_resolver[1] = atoi(argv[5]);
    ipaddr_aton("127.0.0.1", &g_netif.gw);
    g_wake = eventfd(0, EFD_NONBLOCK);
    g_event = eventfd(0, 0);
    assert(dns_server_start());

    for (;;) {
        struct pollfd fds[4 + PCBS] = {{0, POLLIN, 0}, {g_wake, POLLIN, 0}};
        for (int i = 0; i < 2; ++i) {
            fds[2 + i] = (struct pollfd){g_udp[i].fd, POLLIN, 0};
        }
        bool again = false;
        for (int i = 0; i < PCBS; ++i) {
            const struct tcp_pcb *p = g_tcp[i];
            const bool full = p && (p->window >= WINDOW || !p->recv);
            fds[4 + i] = (struct pollfd){
                p && (!full || p->listening || p->connecting) ? p->fd : -1,
                p && p->connecting ? POLLOUT : POLLIN, 0};
            again = again || (p && p->unacked > 0);
        }
        poll(fds, 4 + PCBS, again ? 0 : 50);

        if (fds[0].revents && !command()) {
            _exit(0);
        }
        uint64_t count;
        (void)!read(g_wake, &count, sizeof count);
        for (int i = 0; i < 2; ++i) {
            uint8_t data[5000];
            struct sockaddr_in from;
            socklen_t from_len = sizeof from;
            ssize_t n;
            while ((n = recvfrom(g_udp[i].fd, data, sizeof data, 0,
                                 (struct sockaddr *)&from, &from_len)) > 0) {
                struct pbuf *b = pbuf_alloc(PBUF_TRANSPORT, (u16_t)n, 0);
                memcpy(b->payload, data, (size_t)n);
                const ip_addr_t addr = {from.sin_addr.s_addr};
                const uint16_t port = ntohs(from.sin_port);
                g_udp[i].recv(NULL, &g_udp[i], b, &addr,
                              port == g_router_port ? 53 : port);
            }
        }
        for (int i = 0; i < PCBS; ++i) {
            if (g_tcp[i] && !g_tcp[i]->ended) {
                tcp_turn(g_tcp[i], fds[4 + i].revents);
            }
        }
        if (!dns_server_poll(uptime_ms())) {
            fprintf(stderr, "core 1 does not answer\n");
            abort();
        }
        for (int i = 0; i < PCBS; ++i) {
            if (g_tcp[i] && g_tcp[i]->ended) {
                close(g_tcp[i]->fd);
                free(g_tcp[i]);
                g_tcp[i] = NULL;
            }
        }
    }
}
