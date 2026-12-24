// DNS over TCP on port 53: one client connection at a time. Its queries are
// answered in order, each forwarded over TLS with all the others (dot.c), or
// to the router over a TCP connection of its own; the client's connection
// stays open until the client closes it, or 2 s after the last answer. A
// second client that connects meanwhile is refused; clients seldom use TCP
// other than after a truncated UDP answer, so this is rare.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void dns_tcp_start(void);
void dns_tcp_poll(uint32_t now_ms);

// The DNS over TLS side, called by dns_server.c for what dot_handler_t
// asks. next: 0 if this client has nothing to send. reply: false if it is
// not this client's. unsend: true if this client still waits.
size_t dns_tcp_dot_next(uint8_t *msg);
bool dns_tcp_dot_reply(uint16_t id, const uint8_t *msg, size_t len, size_t at,
                       size_t total);
bool dns_tcp_dot_unsend(void);
void dns_tcp_dot_fail(void);
bool dns_tcp_dot_id(uint16_t id); // in use by this client
