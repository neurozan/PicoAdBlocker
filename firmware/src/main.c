// PicoAdBlocker for the Raspberry Pi Pico 2 W.
//
// Core 0 runs one event loop: the Wi-Fi driver and lwIP (polled, no RTOS),
// the Wi-Fi state machine and the watchdog. Core 1 is left for the list
// updater (phase 4).
#include <stdio.h>

#include "flash_layout.h"
#include "hardware/watchdog.h"
#include "http.h"
#include "lwip/dns.h"
#include "lwip/netif.h"
#include "net.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#include "status_page.h"
#include "wifi_secrets.h"

// Mistakes in wifi_secrets.h stop the build instead of failing on the air.
_Static_assert(sizeof WIFI_SSID - 1 >= 1 && sizeof WIFI_SSID - 1 <= 32,
               "WIFI_SSID must be 1 to 32 characters");
_Static_assert(sizeof WIFI_PASSWORD - 1 == 0 ||
               (sizeof WIFI_PASSWORD - 1 >= 8 && sizeof WIFI_PASSWORD - 1 <= 63),
               "WIFI_PASSWORD must be 8 to 63 characters, or \"\" if open");
_Static_assert(sizeof WIFI_COUNTRY - 1 == 2,
               "WIFI_COUNTRY must be two capital letters, e.g. \"PT\"");

#define WATCHDOG_MS 8000u
#define LOOP_MAX_SLEEP_MS 100u

static void ip_text(char *out, size_t cap, const ip4_addr_t *ip)
{
    if (ip && !ip4_addr_isany(ip)) {
        ip4addr_ntoa_r(ip, out, (int)cap);
    } else {
        snprintf(out, cap, "-");
    }
}

static size_t render_status(char *out, size_t cap)
{
    struct netif *nif = &cyw43_state.netif[CYW43_ITF_STA];
    // lwIP keeps the last lease's addresses after the link drops; show them
    // only while connected.
    const bool up = net_is_up();
    char ip[16], gw[16], dns[16];
    ip_text(ip, sizeof ip, up ? netif_ip4_addr(nif) : NULL);
    ip_text(gw, sizeof gw, up ? netif_ip4_gw(nif) : NULL);
    ip_text(dns, sizeof dns, up ? ip_2_ip4(dns_getserver(0)) : NULL);

    status_info_t info = {
        .version = PICOADBLOCKER_VERSION,
        .uptime_s = (uint32_t)(time_us_64() / 1000000u), // no 49-day wrap
        .wifi_state = net_state_text(),
        .ssid = WIFI_SSID,
        .ip = ip,
        .gateway = gw,
        .dns = dns,
    };
    info.have_rssi = up &&
                     cyw43_wifi_get_rssi(&cyw43_state, &info.rssi) == 0;
    return status_page_render(out, cap, &info);
}

int main(void)
{
    stdio_init_all();
    watchdog_enable(WATCHDOG_MS, true);
    printf("PicoAdBlocker %s\n", PICOADBLOCKER_VERSION);

    if (cyw43_arch_init_with_country(
            CYW43_COUNTRY(WIFI_COUNTRY[0], WIFI_COUNTRY[1], 0)) != 0) {
        printf("Wi-Fi chip did not start\n");
        for (;;) {
            tight_loop_contents(); // the watchdog restarts us
        }
    }

    net_start(WIFI_SSID, WIFI_PASSWORD);
    http_start(render_status);

    for (;;) {
        cyw43_arch_poll();
        net_poll(to_ms_since_boot(get_absolute_time()));
        watchdog_update();
        cyw43_arch_wait_for_work_until(make_timeout_time_ms(LOOP_MAX_SLEEP_MS));
    }
}
