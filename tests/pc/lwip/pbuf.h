#pragma once
#include "lwip/netif.h"
struct pbuf {
    struct pbuf *next;
    void *payload;
    u16_t tot_len, len;
    uint8_t mem[];
};
#define PBUF_TRANSPORT 0
#define PBUF_RAM 0
struct pbuf *pbuf_alloc(int layer, u16_t len, int type);
u8_t pbuf_free(struct pbuf *p);
u16_t pbuf_copy_partial(const struct pbuf *p, void *to, u16_t len, u16_t at);
void pbuf_cat(struct pbuf *head, struct pbuf *tail);
struct pbuf *pbuf_free_header(struct pbuf *p, u16_t n);
