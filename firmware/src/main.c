// PicoAdBlocker for the Raspberry Pi Pico 2 W.
//
// Core 0 runs one event loop: the Wi-Fi driver and lwIP (polled, no RTOS),
// DNS, the web page, the Wi-Fi state machine and the watchdog. The list is
// read in place from the flash. Core 1 is left for the list updater
// (phase 4).
#include <stdio.h>

#include "dns_engine.h"
#include "dns_server.h"
#include "flash_layout.h"
#include "hardware/watchdog.h"
#include "http.h"
#include "list_lookup.h"
#include "list_verify.h"
#include "lwip/netif.h"
#include "net.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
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

static unsigned s_sectors_valid;
static uint32_t s_valid[LIST_VALID_WORDS]; // one bit per sector

// Checks every sector of the list area (CRC) and counts its domains. A
// sector that fails, half-written by a power cut for example, is left out
// of lookups until it is rewritten (phase 4).
static void load_list(void)
{
    const uint8_t *image = (const uint8_t *)(XIP_BASE + FLASH_LIST_OFFSET);
    uint32_t domains = 0;
    for (unsigned i = 0; i < LIST_SECTOR_COUNT; ++i) {
        const uint8_t *sector = image + (size_t)i * LIST_SECTOR_SIZE;
        if (list_sector_valid(sector, i)) {
            s_valid[i / 32u] |= UINT32_C(1) << (i % 32u);
            ++s_sectors_valid;
            domains += list_sector_count(sector);
        }
    }
    dns_engine_set_list(image, s_valid, domains);
    printf("list: %u of %u sectors valid, %lu domains\n", s_sectors_valid,
           LIST_SECTOR_COUNT, (unsigned long)domains);
}

static uint32_t uptime_s(void)
{
    return (uint32_t)(time_us_64() / 1000000u);
}

static void ip_text(char *out, size_t cap, const ip4_addr_t *ip)
{
    if (ip && !ip4_addr_isany(ip)) {
        ip4addr_ntoa_r(ip, out, (int)cap);
    } else {
        snprintf(out, cap, "-");
    }
}

static void fill_status(status_info_t *info)
{
    // lwIP keeps the last lease's addresses after the link drops; show
    // them only while connected.
    static char ip[16], upstream[16];
    struct netif *nif = &cyw43_state.netif[CYW43_ITF_STA];
    const bool up = net_is_up();
    ip_text(ip, sizeof ip, up ? netif_ip4_addr(nif) : NULL);
    ip_text(upstream, sizeof upstream, up ? netif_ip4_gw(nif) : NULL);

    uint32_t pause_left = 0;
    const uint32_t now = uptime_s();
    *info = (status_info_t){
        .version = PICOADBLOCKER_VERSION,
        .uptime_s = now,
        .protection_on = dns_engine_protection(now, &pause_left),
        .pause_left_s = pause_left,
        .can_block = dns_engine_can_block(),
        .list_domains = dns_engine_list_domains(),
        .list_sectors_valid = s_sectors_valid,
        .stats = dns_engine_stats(),
        .wifi_state = net_state_text(),
        .ssid = WIFI_SSID,
        .ip = ip,
        .upstream = upstream,
    };
    info->have_rssi = up && cyw43_wifi_get_rssi(&cyw43_state, &info->rssi) == 0;
}

int main(void)
{
    stdio_init_all();
    watchdog_enable(WATCHDOG_MS, true);
    printf("PicoAdBlocker %s\n", PICOADBLOCKER_VERSION);

    load_list();

    if (cyw43_arch_init_with_country(
            CYW43_COUNTRY(WIFI_COUNTRY[0], WIFI_COUNTRY[1], 0)) != 0) {
        printf("Wi-Fi chip did not start\n");
        for (;;) {
            tight_loop_contents(); // the watchdog restarts us
        }
    }

    net_start(WIFI_SSID, WIFI_PASSWORD);
    dns_server_start();
    http_start(fill_status);

    for (;;) {
        cyw43_arch_poll();
        const uint32_t now = (uint32_t)(time_us_64() / 1000u);
        net_poll(now);
        dns_server_poll(now);
        watchdog_update();
        cyw43_arch_wait_for_work_until(make_timeout_time_ms(LOOP_MAX_SLEEP_MS));
    }
}
