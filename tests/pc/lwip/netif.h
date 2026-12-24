#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8_t;
typedef uint16_t u16_t;
typedef int8_t err_t;
#define ERR_OK 0
#define ERR_MEM -1
#define ERR_VAL -6
#define ERR_ABRT -13
#define ERR_RST -14
typedef struct { uint32_t addr; } ip4_addr_t; // network order
typedef ip4_addr_t ip_addr_t;
#define IPADDR_TYPE_V4 0u
#define IP_ANY_TYPE ((const ip_addr_t *)0)
struct netif { ip4_addr_t gw; };
extern struct netif *netif_default;
#define netif_ip4_gw(n) (&(n)->gw)
#define ip4_addr_isany(a) ((a)->addr == 0u)
#define ip_addr_copy_from_ip4(dest, src) ((dest) = (src))
#define ip_addr_copy(dest, src) ((dest) = (src))
#define ip_addr_cmp(a, b) ((a)->addr == (b)->addr)
int ipaddr_aton(const char *text, ip_addr_t *addr);
