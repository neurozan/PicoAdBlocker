// lwIP for one polled event loop on core 0: no OS, no threads, no malloc
// (lwIP keeps its own fixed heap of MEM_SIZE bytes). Only what differs from
// lwIP's defaults (src/include/lwip/opt.h): IPv4 with ARP, ICMP, UDP and
// TCP are on there, IPv6 and raw sockets off.
#pragma once

#define NO_SYS 1
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define MEM_ALIGNMENT 4
#define MEM_SIZE 32000 // also holds replies being sent (DNS over TCP, the page)
#define MEMP_NUM_TCP_SEG 32
#define MEMP_NUM_ARP_QUEUE 10
#define PBUF_POOL_SIZE 24
// lwIP's default of 5 TCP connections is too few with DNS over TCP (client
// and router), the status page, the list download and connections still
// closing.
#define MEMP_NUM_TCP_PCB 16
#define MEMP_NUM_TCP_PCB_LISTEN 4
// DHCP, the DNS client, DNS port 53 and the socket to the router.
#define MEMP_NUM_UDP_PCB 6

#define LWIP_DHCP 1
#define LWIP_DNS 1 // the list's host, asked of the router (https.c)
#define LWIP_DHCP_DOES_ACD_CHECK 0

// HTTPS for the list download (lwIP's altcp layer over mbedTLS).
#define LWIP_ALTCP 1
#define LWIP_ALTCP_TLS 1
#define LWIP_ALTCP_TLS_MBEDTLS 1
// lwIP's default, OPTIONAL, completes the handshake even when the chain or
// the host name does not check out. REQUIRED refuses the connection.
#define ALTCP_MBEDTLS_AUTHMODE MBEDTLS_SSL_VERIFY_REQUIRED

#define TCP_MSS 1460
// A TLS record (up to 16 KiB) is decrypted only once it is all here, and
// lwIP opens the window again only for decrypted bytes, and only in steps
// (TCP_WND_UPDATE_THRESHOLD): with less than a record and a step, the server
// can be left waiting for room that is never announced. https.c checks it.
#define TCP_WND (16 * TCP_MSS)
#define TCP_SND_BUF (8 * TCP_MSS)
// A lost packet goes again after 1 s (RFC 6298) until the connection has
// measured its own time. lwIP's default, 3 s, is longer than dot.c waits for
// a connection and than a query may take.
#define LWIP_TCP_RTO_TIME 1000
#define TCP_SND_QUEUELEN ((4 * (TCP_SND_BUF) + (TCP_MSS - 1)) / (TCP_MSS))

#define LWIP_NETIF_HOSTNAME 1
#define LWIP_NETIF_TX_SINGLE_PBUF 1

#define LWIP_CHKSUM_ALGORITHM 3
#define LWIP_STATS 0
