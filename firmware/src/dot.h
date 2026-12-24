// DNS over TLS (RFC 7858) to the resolver in config.h: one connection,
// opened when a query needs it, kept while the resolver keeps it, and
// shared by every query. This side, on core 0, owns the connection; the
// encryption runs on core 1 (dot_tls.c), so the seconds of arithmetic of a
// handshake never hold up DNS.
//
// Queries stay with whoever forwards them (dns_server.c, dns_tcp.c) until
// answered. When one is waiting, dot.c asks for it; if the connection ends
// first, it asks again on the next one.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    // Writes the next query not yet sent, at most DNS_QUERY_MAX bytes
    // (dns_engine.h); returns its length, 0 for none.
    size_t (*next)(uint8_t *msg);
    // Bytes [at, at + len) of a reply `total` long with this ID, in order.
    // All of one up to DNS_PROTOCOL_MAX_UDP_PACKET comes in one call; the
    // rest of a longer one follows in pieces. msg may be written over, up to
    // DNS_PROTOCOL_MAX_UDP_PACKET bytes.
    void (*reply)(uint16_t id, uint8_t *msg, size_t len, size_t at,
                  size_t total);
    // The connection ended: what was sent and not answered is unsent again.
    // If a query still waits, it calls dot_wanted().
    void (*unsend)(void);
    // No resolver address works: every query waiting for one fails now.
    void (*fail)(void);
} dot_handler_t;

typedef struct {
    bool connected;
    unsigned server;       // index in DOT_SERVER_IPS, in use or next
    uint32_t handshakes;   // completed
    uint32_t failures;     // connections that ended before that
    uint32_t handshake_ms; // of the last completed one
    unsigned stack_used, stack_size; // of core 1
} dot_status_t;

// Starts core 1. Call once, after cyw43_arch_init(). False if out of memory.
// Without DNS_OVER_TLS core 1 only sleeps: flash_store.c and button.c count
// on it being there to stop.
bool dot_start(const dot_handler_t *h);

// True if a query may wait for the resolver: false for a few seconds after
// the last address has failed (the first may have failed long before). Also starts connecting if need be.
bool dot_wanted(void);

// Passes on the replies that have come. Call before looking for queries that
// ran out of time, with the same `now_ms`.
void dot_read(uint32_t now_ms);

// A query that came at `asked_ms` and was sent timed out: if nothing has
// come from the resolver since, the connection is dead.
void dot_timed_out(uint32_t asked_ms, uint32_t now_ms);

// Moves bytes and state. Call on every loop turn. False if core 1 no longer
// answers: the watchdog should restart the board.
bool dot_poll(uint32_t now_ms);

dot_status_t dot_status(void);
