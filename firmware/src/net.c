#include "net.h"

#include <stdio.h>

#include "pico/cyw43_arch.h"

#define RETRY_FIRST_MS 5000u
#define RETRY_MAX_MS 60000u
#define JOIN_TIMEOUT_MS 30000u // association plus DHCP

static const char *s_ssid;
static const char *s_password;
static bool s_up;
static bool s_joining;
static uint32_t s_join_started_ms;
static uint32_t s_next_try_ms;
static uint32_t s_retry_ms = RETRY_FIRST_MS;
static const char *s_state = "starting";
static int s_led = -1;

// The LED sits on the Wi-Fi chip, so only talk to it when it changes.
static void led(int on)
{
    if (on != s_led) {
        s_led = on;
        cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, on);
    }
}

static void join(uint32_t now_ms)
{
    const uint32_t auth = s_password[0] ? CYW43_AUTH_WPA2_AES_PSK
                                        : CYW43_AUTH_OPEN;
    printf("wifi: joining \"%s\"\n", s_ssid);
    // On an immediate error there is nothing to wait for: the next attempt
    // comes after the usual retry delay.
    s_joining = cyw43_arch_wifi_connect_async(s_ssid, s_password, auth) == 0;
    s_state = s_joining ? "connecting" : "driver error";
    s_join_started_ms = now_ms;
    s_next_try_ms = now_ms + s_retry_ms;
    if (s_retry_ms < RETRY_MAX_MS) {
        s_retry_ms *= 2;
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
            s_state = "connected";
            // Power saving delays every packet by up to the beacon
            // interval; a DNS server on mains power should not wait.
            cyw43_wifi_pm(&cyw43_state, CYW43_NONE_PM);
            led(1);
            printf("wifi: up, address %s\n",
                   ip4addr_ntoa(netif_ip4_addr(&cyw43_state.netif[0])));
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
        switch (link) {
        case CYW43_LINK_DOWN: // not started yet
        case CYW43_LINK_JOIN:
        case CYW43_LINK_NOIP:
            if (now_ms - s_join_started_ms < JOIN_TIMEOUT_MS) {
                return;
            }
            s_state = link == CYW43_LINK_NOIP ? "no address from DHCP"
                                              : "join timed out";
            cyw43_wifi_leave(&cyw43_state, CYW43_ITF_STA);
            break;
        case CYW43_LINK_NONET:
            s_state = "network not found";
            break;
        case CYW43_LINK_BADAUTH:
            s_state = "wrong password";
            break;
        default:
            s_state = "connection failed";
            break;
        }
        s_joining = false;
        printf("wifi: %s\n", s_state);
    }

    // Slow blink while not connected.
    led((int)((now_ms / 500u) % 2u));

    if ((int32_t)(now_ms - s_next_try_ms) >= 0) {
        join(now_ms);
    }
}

bool net_is_up(void)
{
    return s_up;
}

const char *net_state_text(void)
{
    return s_state;
}
