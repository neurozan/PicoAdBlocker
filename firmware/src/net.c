#include "net.h"

#include <stdio.h>

#include "pico/cyw43_arch.h"

#define RETRY_FIRST_MS 5000u
#define RETRY_MAX_MS 60000u
#define JOIN_TIMEOUT_MS 30000u // association plus DHCP
#define RSSI_EVERY_MS 10000u

static const char *s_ssid;
static const char *s_password;
static bool s_up;
static bool s_joining;
static uint32_t s_join_started_ms;
static uint32_t s_next_try_ms;
static uint32_t s_retry_ms = RETRY_FIRST_MS;
static int32_t s_rssi;
static uint32_t s_rssi_ms;

static void join(uint32_t now_ms)
{
    const uint32_t auth = s_password[0] ? CYW43_AUTH_WPA2_AES_PSK
                                        : CYW43_AUTH_OPEN;
    printf("wifi: joining \"%s\"\n", s_ssid);
    // On an immediate error there is nothing to wait for: the next attempt
    // comes after the usual retry delay.
    s_joining = cyw43_arch_wifi_connect_async(s_ssid, s_password, auth) == 0;
    if (!s_joining) {
        printf("wifi: driver error\n");
    }
    s_join_started_ms = now_ms;
    s_next_try_ms = now_ms + s_retry_ms;
    s_retry_ms *= 2;
    if (s_retry_ms > RETRY_MAX_MS) {
        s_retry_ms = RETRY_MAX_MS;
    }
}

void net_start(const char *ssid, const char *password)
{
    s_ssid = ssid;
    s_password = password;
    cyw43_arch_enable_sta_mode();
    s_next_try_ms = 0;
}

void net_poll(uint32_t now_ms)
{
    const int link = cyw43_tcpip_link_status(&cyw43_state, CYW43_ITF_STA);

    if (link == CYW43_LINK_UP) {
        if (!s_up) {
            s_up = true;
            s_joining = false;
            s_retry_ms = RETRY_FIRST_MS;
            // Power saving delays every packet by up to the beacon
            // interval; a DNS server on mains power should not wait.
            cyw43_wifi_pm(&cyw43_state, CYW43_NONE_PM);
            printf("wifi: up, address %s\n",
                   ip4addr_ntoa(netif_ip4_addr(&cyw43_state.netif[0])));
        }
        // Asked here, in the main loop, never from a network callback: the
        // query goes to the Wi-Fi chip, which also delivers the packets.
        if ((int32_t)(now_ms - s_rssi_ms) >= 0) {
            s_rssi_ms = now_ms + RSSI_EVERY_MS;
            cyw43_wifi_get_rssi(&cyw43_state, &s_rssi);
        }
        return;
    }

    if (s_up) {
        s_up = false;
        s_joining = false;
        s_next_try_ms = now_ms;
        printf("wifi: link lost (%d)\n", link);
    }

    if (s_joining) {
        const char *why;
        switch (link) {
        case CYW43_LINK_DOWN: // not started yet
        case CYW43_LINK_JOIN:
        case CYW43_LINK_NOIP:
            if (now_ms - s_join_started_ms < JOIN_TIMEOUT_MS) {
                return;
            }
            why = link == CYW43_LINK_NOIP ? "no address from DHCP"
                                          : "join timed out";
            cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA);
            break;
        case CYW43_LINK_NONET:
            why = "network not found";
            break;
        case CYW43_LINK_BADAUTH:
            why = "wrong password";
            break;
        default:
            why = "connection failed";
            break;
        }
        s_joining = false;
        printf("wifi: %s\n", why);
    }

    if ((int32_t)(now_ms - s_next_try_ms) >= 0) {
        join(now_ms);
    }
}

bool net_is_up(void)
{
    return s_up;
}

int32_t net_rssi(void)
{
    return s_rssi;
}
