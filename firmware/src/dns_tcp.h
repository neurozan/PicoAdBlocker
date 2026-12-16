// DNS over TCP on port 53: one client connection at a time. Its queries are
// answered in order, each forwarded to the router over a TCP connection of
// its own; the client's connection stays open until the client closes it,
// or 2 s after the last answer. A second client that connects meanwhile is
// refused; clients use TCP only after a truncated UDP answer, so this is
// rare.
#pragma once

#include <stdint.h>

void dns_tcp_start(void);
void dns_tcp_poll(uint32_t now_ms);
