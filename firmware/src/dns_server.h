// DNS on port 53, UDP and TCP, forwarding over TLS to the resolver in
// config.h (dot.c) or to the router (the DHCP gateway). Transport only:
// every decision is in dns_engine.c.
#pragma once

#include <stdbool.h>
#include <stdint.h>

// How long a query may take, whoever answers it: then its client gets a
// SERVFAIL.
#define DNS_TIMEOUT_MS 2500u

// False if out of memory.
bool dns_server_start(void);

// Expires forwarded queries and TCP deadlines, and moves the DNS over TLS.
// Call on every loop turn. False if core 1 no longer answers.
bool dns_server_poll(uint32_t now_ms);

// A random ID for a query to the resolver (dot) or the router that none in
// flight there uses.
uint16_t dns_server_new_id(bool dot);
