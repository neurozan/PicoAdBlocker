// DNS over TCP on port 53: one client connection at a time, one query per
// connection, forwarded to the router over its own TCP connection. A second
// client that connects meanwhile is refused; clients use TCP only after a
// truncated UDP answer, so this is rare.
#pragma once

#include <stdint.h>

void dns_tcp_start(void);
void dns_tcp_poll(uint32_t now_ms);
