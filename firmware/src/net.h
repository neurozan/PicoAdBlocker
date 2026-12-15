// Wi-Fi station: joins the network, gets an address by DHCP and rejoins on
// its own when the link drops.
#pragma once

#include <stdbool.h>
#include <stdint.h>

// cyw43_arch must already be initialised with the country code.
// The strings must outlive the program (they are the secrets.h ones).
void net_start(const char *ssid, const char *password);

// Call on every turn of the main loop.
void net_poll(uint32_t now_ms);

bool net_is_up(void);

// Signal strength in dBm, read every 10 s.
int32_t net_rssi(void);
