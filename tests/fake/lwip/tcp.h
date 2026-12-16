// A fake of the parts of lwIP's raw TCP API that dns_tcp.c uses, for
// tests/test_dns_tcp.c. Same names and signatures; the test drives the
// callbacks and checks how the module uses the pcbs.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lwip/netif.h"
#include "lwip/pbuf.h"

typedef int8_t err_t;
#define ERR_OK 0
#define ERR_MEM -1
#define ERR_VAL -6
#define ERR_ABRT -13
#define ERR_RST -14
#define ERR_CLSD -15

#define IPADDR_TYPE_V4 0u
#define IP_ANY_TYPE ((const ip_addr_t *)0)
#define TCP_WRITE_FLAG_COPY 1u

struct tcp_pcb;
typedef err_t (*tcp_recv_fn)(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                             err_t err);
typedef err_t (*tcp_sent_fn)(void *arg, struct tcp_pcb *pcb, u16_t len);
typedef void (*tcp_err_fn)(void *arg, err_t err);
typedef err_t (*tcp_connected_fn)(void *arg, struct tcp_pcb *pcb, err_t err);
typedef err_t (*tcp_accept_fn)(void *arg, struct tcp_pcb *pcb, err_t err);

struct tcp_pcb {
    void *arg;
    tcp_recv_fn recv;
    tcp_sent_fn sent;
    tcp_err_fn errf;
    tcp_connected_fn connected;
    tcp_accept_fn accept;
    bool listening, connecting, closed, aborted;
    ip_addr_t remote;
    uint16_t port;
    size_t sndbuf;     // room lwIP has left
    uint8_t out[70000]; // everything written, in order
    size_t out_len;
    size_t unacked;    // written, not yet acknowledged
};

struct tcp_pcb *tcp_new_ip_type(uint8_t type);
err_t tcp_bind(struct tcp_pcb *pcb, const ip_addr_t *addr, u16_t port);
struct tcp_pcb *tcp_listen_with_backlog(struct tcp_pcb *pcb, u8_t backlog);
void tcp_accept(struct tcp_pcb *pcb, tcp_accept_fn accept);
void tcp_arg(struct tcp_pcb *pcb, void *arg);
void tcp_recv(struct tcp_pcb *pcb, tcp_recv_fn recv);
void tcp_sent(struct tcp_pcb *pcb, tcp_sent_fn sent);
void tcp_err(struct tcp_pcb *pcb, tcp_err_fn err);
err_t tcp_connect(struct tcp_pcb *pcb, const ip_addr_t *addr, u16_t port,
                  tcp_connected_fn connected);
err_t tcp_write(struct tcp_pcb *pcb, const void *data, u16_t len, u8_t flags);
err_t tcp_output(struct tcp_pcb *pcb);
u16_t tcp_sndbuf(const struct tcp_pcb *pcb);
void tcp_recved(struct tcp_pcb *pcb, u16_t len);
err_t tcp_close(struct tcp_pcb *pcb);
void tcp_abort(struct tcp_pcb *pcb);
#define tcp_nagle_disable(pcb) ((void)(pcb))
