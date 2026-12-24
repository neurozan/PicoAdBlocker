#pragma once
#include "lwip/pbuf.h"
struct tcp_pcb;
typedef err_t (*tcp_recv_fn)(void *, struct tcp_pcb *, struct pbuf *, err_t);
typedef err_t (*tcp_sent_fn)(void *, struct tcp_pcb *, u16_t);
typedef void (*tcp_err_fn)(void *, err_t);
typedef err_t (*tcp_connected_fn)(void *, struct tcp_pcb *, err_t);
typedef err_t (*tcp_accept_fn)(void *, struct tcp_pcb *, err_t);
#define TCP_WRITE_FLAG_COPY 1u
struct tcp_pcb *tcp_new_ip_type(u8_t type);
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
