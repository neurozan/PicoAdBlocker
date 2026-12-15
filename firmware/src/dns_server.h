// DNS on port 53, UDP and TCP, forwarding to the router (the DHCP gateway).
// Transport only: every decision is in dns_engine.c.
#pragma once

#include <stdint.h>

void dns_server_start(void);

// Expires forwarded queries and TCP deadlines. Call on every loop turn.
void dns_server_poll(uint32_t now_ms);
