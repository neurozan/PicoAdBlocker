// lwIP for one polled event loop on core 0: no OS, no threads, no malloc
// (lwIP keeps its own fixed heap of MEM_SIZE bytes).
#pragma once

#define NO_SYS 1
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define MEM_LIBC_MALLOC 0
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

#define LWIP_IPV4 1
#define LWIP_IPV6 0
#define LWIP_ARP 1
#define LWIP_ETHERNET 1
#define LWIP_ICMP 1
#define LWIP_RAW 0 // ICMP echo works without it
#define LWIP_UDP 1
#define LWIP_TCP 1
#define LWIP_DHCP 1
#define LWIP_DNS 1 // the list's host, asked of the router (https.c)
#define DHCP_DOES_ARP_CHECK 0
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
// lwIP opens the window again only for decrypted bytes: a window smaller
// than one record stalls the download.
#define TCP_WND (12 * TCP_MSS)
#define TCP_SND_BUF (8 * TCP_MSS)
#define TCP_SND_QUEUELEN ((4 * (TCP_SND_BUF) + (TCP_MSS - 1)) / (TCP_MSS))

#define LWIP_NETIF_STATUS_CALLBACK 1
#define LWIP_NETIF_LINK_CALLBACK 1
#define LWIP_NETIF_HOSTNAME 1
#define LWIP_NETIF_TX_SINGLE_PBUF 1

#define LWIP_CHKSUM_ALGORITHM 3
#define LWIP_STATS 0
#define LWIP_STATS_DISPLAY 0
#define LWIP_DEBUG 0
