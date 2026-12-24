// The TLS of DNS over TLS, on core 1: it turns the queries of dot.c into
// encrypted bytes and the encrypted replies back into plain ones. It works
// on memory only, never the network or the flash: core 0 moves the bytes
// to and from lwIP, and decides when to connect, to whom and for how long.
#pragma once

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "ring.h"

// Core 0 sets `run` for one connection and clears it to end it. Core 1
// answers through `state`, which returns to IDLE once `run` is clear; the
// rings may be cleared only then.
typedef enum {
    DOT_TLS_IDLE = 0,
    DOT_TLS_HANDSHAKE,
    DOT_TLS_UP,
    DOT_TLS_ENDED, // refused, failed or closed: waits for `run` to clear
} dot_tls_state_t;

typedef struct {
    atomic_bool run;
    atomic_bool eof;   // the connection closed: nothing more comes in `in`
    atomic_int state;  // dot_tls_state_t
    atomic_int error;  // mbedTLS's, of the connection that ENDED
    ring_t in, out;         // encrypted: from and to the resolver
    ring_t queries, replies; // plain, each message after its two-byte length
} dot_tls_t;

extern dot_tls_t dot_tls;

// On core 0, once, before core 1 starts: what allocates at length or can
// fail. False if out of memory.
bool dot_tls_init(void);

// Core 1's whole life. Calls wake_core0() after everything core 0 may wait
// for; core 0 wakes this side with __sev().
void dot_tls_run(void (*wake_core0)(void));
