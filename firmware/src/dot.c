// One connection at a time, driven from dot_poll():
//
//   IDLE        nothing to do, or waiting out a pause
//   CONNECTING  TCP on its way
//   RUNNING     core 1 shakes hands, then moves data
//   STOPPING    ended: core 1 is told, and has yet to let go of the queues
//
// The lwIP callbacks only take note; everything else happens in the poll.
#include "dot.h"

#include <stdio.h>

#include "config.h"
#include "dns_engine.h"
#include "dns_protocol.h"
#include "dot_tls.h"
#include "hardware/sync.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "pico/cyw43_arch.h"
#include "pico/multicore.h"

#define DOT_PORT 853
#define CONNECT_MS 2000u    // for TCP
#define HANDSHAKE_MS 10000u // for TLS; a full one takes core 1 a few seconds
#define PAUSE_MS 5000u      // once the last address has failed
#define STOP_MS 5000u       // core 1's longest single step is far below
#define PART_MAX DNS_PROTOCOL_MAX_UDP_PACKET

typedef enum { D_IDLE, D_CONNECTING, D_RUNNING, D_STOPPING } dot_state_t;

static const char *const k_servers[] = {DOT_SERVER_IPS};
#define SERVER_COUNT (sizeof k_servers / sizeof k_servers[0])

static dot_handler_t s_h;
static dot_state_t s_state;
static bool s_wanted;      // a query waits for a connection
static uint32_t s_since;   // when s_state began
static bool s_paused;
static uint32_t s_pause_from;
static struct tcp_pcb *s_pcb;
static bool s_tcp_up, s_tcp_over;
static struct pbuf *s_in; // received, not yet given to core 1
static bool s_answered;   // a reply came on this connection
static uint32_t s_heard;  // when the last bytes of a reply did
static dot_status_t s_status;

// The reply being read: its length and how much of it was passed on.
static uint8_t s_part[PART_MAX];
static size_t s_total, s_at; // s_total 0: between replies
static uint16_t s_id;

// ---- core 1 ----------------------------------------------------------------

#define STACK_WORDS 3072u // 12 KiB; the page shows how much was used
#define STACK_PATTERN 0xA5A5A5A5u
static uint32_t __attribute__((aligned(8))) s_stack[STACK_WORDS];

// Ends core 0's sleep in cyw43_arch_wait_for_work_until(): dot_poll() then
// does the work.
static void woken(async_context_t *context, async_when_pending_worker_t *w)
{
    (void)context;
    (void)w;
}
static async_when_pending_worker_t s_wake = {.do_work = woken};

static void wake_core0(void)
{
    async_context_set_work_pending(cyw43_arch_async_context(), &s_wake);
}

static void core1_main(void)
{
#ifdef __arm__
    // Past the bottom of its stack the core faults instead of overwriting
    // memory; core 0 then finds it does not answer.
    __asm volatile("msr msplim, %0" : : "r"(s_stack));
#endif
    // From here on, core 0 can stop this core while it writes the flash.
    multicore_lockout_victim_init();
    dot_tls_run(wake_core0);
}

bool dot_start(const dot_handler_t *h)
{
    s_h = *h;
    if (DNS_OVER_TLS && !dot_tls_init()) {
        return false;
    }
    async_context_add_when_pending_worker(cyw43_arch_async_context(), &s_wake);
    for (size_t i = 0; i < STACK_WORDS; ++i) {
        s_stack[i] = STACK_PATTERN;
    }
    multicore_launch_core1_with_stack(core1_main, s_stack, sizeof s_stack);
    while (!multicore_lockout_victim_is_initialized(1)) {
        tight_loop_contents(); // nothing may write the flash before this
    }
    return true;
}

// ---- lwIP's side -----------------------------------------------------------

static err_t on_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    (void)pcb;
    (void)err;
    s_tcp_up = true;
    return ERR_OK;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    (void)arg;
    (void)pcb;
    (void)err;
    if (!p) {
        s_tcp_over = true;
    } else if (s_in) {
        pbuf_cat(s_in, p);
    } else {
        s_in = p;
    }
    return ERR_OK;
}

static void on_err(void *arg, err_t err)
{
    (void)arg;
    (void)err;
    s_pcb = NULL; // lwIP has freed it
    s_tcp_over = true;
}

static void enter(dot_state_t state, uint32_t now)
{
    s_state = state;
    s_since = now;
}

static void start_connection(uint32_t now)
{
    s_tcp_up = s_tcp_over = s_answered = false;
    s_total = s_at = 0;
    enter(D_CONNECTING, now);
    ip_addr_t addr;
    s_pcb = ipaddr_aton(k_servers[s_status.server], &addr)
                ? tcp_new_ip_type(IPADDR_TYPE_V4) : NULL;
    if (!s_pcb) {
        s_tcp_over = true;
        return;
    }
    tcp_nagle_disable(s_pcb);
    tcp_recv(s_pcb, on_recv);
    tcp_err(s_pcb, on_err);
    if (tcp_connect(s_pcb, &addr, DOT_PORT, on_connected) != ERR_OK) {
        s_tcp_over = true;
    }
}

// Ends the connection. One that answered nothing counts against its
// address: the next goes to the next address, and after the last, to the
// first again but not before a pause. No pause after a mere timeout
// (`silent`): it may be one name that nobody can resolve. `error`: mbedTLS's,
// or 0.
static void end_connection(uint32_t now, bool silent, int error)
{
    if (s_pcb) {
        struct tcp_pcb *pcb = s_pcb;
        s_pcb = NULL;
        tcp_recv(pcb, NULL);
        tcp_err(pcb, NULL);
        // No reply can be lost: this side has given up on the rest.
        tcp_abort(pcb);
    }
    if (s_in) {
        pbuf_free(s_in);
        s_in = NULL;
    }
    atomic_store(&dot_tls.run, false);
    __sev();
    enter(D_STOPPING, now);
    s_h.unsend();
    if (!s_status.connected) {
        ++s_status.failures;
        if (error) {
            printf("dot: no connection to %s (TLS error -0x%04x)\n",
                   k_servers[s_status.server], (unsigned)-error);
        } else {
            printf("dot: no answer from %s\n", k_servers[s_status.server]);
        }
    }
    s_status.connected = false;
    if (!s_answered) {
        s_status.server = (s_status.server + 1u) % SERVER_COUNT;
        if (s_status.server == 0u && !silent) {
            s_paused = true;
            s_pause_from = now;
            s_wanted = false;
            s_h.fail();
        }
    }
}

// Encrypted bytes, both ways between lwIP and core 1.
static void move_encrypted(void)
{
    size_t taken = 0;
    while (s_in) {
        const size_t n = ring_write(&dot_tls.in, s_in->payload, s_in->len);
        taken += n;
        // Frees the first pbuf of the chain once it is all read.
        s_in = pbuf_free_header(s_in, (u16_t)n);
        if (n == 0) {
            break;
        }
    }
    if (taken > 0 && s_pcb) {
        tcp_recved(s_pcb, (u16_t)taken);
    }
    if (s_tcp_over && !s_in) {
        atomic_store(&dot_tls.eof, true);
    }

    const uint8_t *data;
    size_t n;
    bool wrote = false;
    while (s_pcb && (n = ring_readable(&dot_tls.out, &data)) > 0) {
        const size_t room = tcp_sndbuf(s_pcb);
        n = n < room ? n : room;
        if (n == 0 || tcp_write(s_pcb, data, (u16_t)n,
                                TCP_WRITE_FLAG_COPY) != ERR_OK) {
            break; // again on the next turn
        }
        ring_read_done(&dot_tls.out, n);
        wrote = true;
    }
    if (wrote) {
        tcp_output(s_pcb);
    }
}

// Queries into the connection, as long as a whole one fits.
static void send_queries(void)
{
    uint8_t frame[2u + DNS_QUERY_MAX];
    size_t len;
    s_wanted = false; // what does not fit yet still waits, see unsend()
    while (ring_room(&dot_tls.queries) >= sizeof frame &&
           (len = s_h.next(frame + 2)) > 0) {
        dns_protocol_write_u16(frame, (uint16_t)len);
        ring_write(&dot_tls.queries, frame, 2u + len);
    }
}

// Passes the replies on. False for bytes that are no DNS message.
static bool read_replies(uint32_t now)
{
    for (;;) {
        if (s_total == 0) {
            if (ring_used(&dot_tls.replies) < 2u) {
                return true;
            }
            uint8_t prefix[2];
            ring_read(&dot_tls.replies, prefix, 2);
            s_total = dns_protocol_read_u16(prefix);
            s_at = 0;
            if (s_total < DNS_PROTOCOL_HEADER_SIZE) {
                return false;
            }
        }
        // The first piece whole, so a normal reply comes in one call. The
        // queue is no smaller than a piece (checked below).
        size_t n = s_total - s_at;
        n = n < PART_MAX ? n : PART_MAX;
        if (ring_used(&dot_tls.replies) < n) {
            return true;
        }
        ring_read(&dot_tls.replies, s_part, n);
        s_heard = now;
        s_answered = true;
        if (s_at == 0) {
            s_id = dns_protocol_read_u16(s_part);
        }
        s_h.reply(s_id, s_part, n, s_at, s_total);
        s_at += n;
        if (s_at == s_total) {
            s_total = 0;
        }
    }
}
_Static_assert(RING_SIZE >= PART_MAX, "a piece of a reply must fit the queue");

static void run_connection(uint32_t now)
{
    // Read before the replies, so none that core 1 left behind is missed.
    const int state = atomic_load(&dot_tls.state);
    move_encrypted();
    if (state == DOT_TLS_UP && !s_status.connected) {
        s_status.connected = true;
        ++s_status.handshakes;
        s_status.handshake_ms = now - s_since;
        s_heard = now;
        printf("dot: connected to %s in %lu ms\n", k_servers[s_status.server],
               (unsigned long)s_status.handshake_ms);
    }
    const bool good = read_replies(now);
    if (state == DOT_TLS_ENDED) {
        end_connection(now, false, atomic_load(&dot_tls.error));
    } else if (!good) {
        end_connection(now, false, 0);
    } else if (s_status.connected) {
        send_queries();
    } else if (now - s_since >= HANDSHAKE_MS) {
        end_connection(now, false, 0);
    }
    __sev(); // core 1 may have bytes, or room for them
}

bool dot_poll(uint32_t now)
{
    if (s_paused && now - s_pause_from >= PAUSE_MS) {
        s_paused = false;
    }
    if (s_state == D_STOPPING &&
        atomic_load(&dot_tls.state) == DOT_TLS_IDLE) {
        ring_clear(&dot_tls.in);
        ring_clear(&dot_tls.out);
        ring_clear(&dot_tls.queries);
        ring_clear(&dot_tls.replies);
        atomic_store(&dot_tls.eof, false);
        enter(D_IDLE, now); // and on to the next connection, if one is wanted
    }
    switch (s_state) {
    case D_IDLE:
        if (s_wanted && !s_paused) {
            s_wanted = false;
            start_connection(now);
        }
        break;
    case D_CONNECTING:
        if (s_tcp_over || now - s_since >= CONNECT_MS) {
            end_connection(now, false, 0);
        } else if (s_tcp_up) {
            enter(D_RUNNING, now);
            atomic_store(&dot_tls.run, true);
            __sev();
        }
        break;
    case D_RUNNING:
        run_connection(now);
        break;
    case D_STOPPING:
        return now - s_since < STOP_MS;
    }
    return true;
}

bool dot_wanted(void)
{
    if (!s_paused) {
        s_wanted = true;
    }
    return !s_paused;
}

void dot_read(uint32_t now)
{
    if (s_state == D_RUNNING && s_status.connected && !read_replies(now)) {
        end_connection(now, false, 0);
    }
}

void dot_timed_out(uint32_t asked_ms, uint32_t now)
{
    if (s_state == D_RUNNING && s_status.connected &&
        (int32_t)(s_heard - asked_ms) <= 0) {
        end_connection(now, true, 0);
    }
}

dot_status_t dot_status(void)
{
    size_t free_words = 0;
    while (free_words < STACK_WORDS && s_stack[free_words] == STACK_PATTERN) {
        ++free_words;
    }
    s_status.stack_size = sizeof s_stack;
    s_status.stack_used =
        (unsigned)(sizeof s_stack - free_words * sizeof s_stack[0]);
    return s_status;
}
