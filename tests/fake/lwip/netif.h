#pragma once

#include <stdint.h>

typedef struct {
    uint32_t addr;
} ip4_addr_t;
typedef ip4_addr_t ip_addr_t;

struct netif {
    ip4_addr_t gw;
};
extern struct netif *netif_default;

#define netif_ip4_gw(n) (&(n)->gw)
#define ip4_addr_isany(a) ((a)->addr == 0u)
#define ip_addr_copy_from_ip4(dest, src) ((dest) = (src))
