// PicoAdBlocker for the Raspberry Pi Pico 2 W.
//
// Core 0 runs one event loop: the Wi-Fi driver and lwIP (polled, no RTOS),
// DNS, the list updates, the status page, the button and the watchdog. The
// list is read in place from the flash. Core 1 runs only the encryption of
// DNS over TLS (dot_tls.c), on memory: the network and the flash stay on
// core 0, which stops core 1 whenever the flash cannot be read.
//
//   LED on            protecting
//   LED slow blink    paused (press BOOTSEL to pause 15 min or resume)
//   LED fast blink    not on the network, or no list yet
#include <stdio.h>

#include "button.h"
#include "dns_engine.h"
#include "dns_server.h"
#include "flash_store.h"
#include "hardware/watchdog.h"
#include "net.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#include "secrets.h"
#include "updater.h"
#include "uptime.h"
#include "web.h"

// Mistakes in secrets.h stop the build instead of failing on the air.
_Static_assert(sizeof WIFI_SSID - 1 >= 1 && sizeof WIFI_SSID - 1 <= 32,
               "WIFI_SSID must be 1 to 32 characters");
_Static_assert(sizeof WIFI_PASSWORD - 1 == 0 ||
               (sizeof WIFI_PASSWORD - 1 >= 8 && sizeof WIFI_PASSWORD - 1 <= 63),
               "WIFI_PASSWORD must be 8 to 63 characters, or \"\" if open");
_Static_assert(sizeof WIFI_COUNTRY - 1 == 2,
               "WIFI_COUNTRY must be two letters, in capitals, e.g. \"PT\"");

#define WATCHDOG_MS 8000u
#define LOOP_MAX_SLEEP_MS 50u
#define BUTTON_PAUSE_MINUTES 15u

// Press: pause for BUTTON_PAUSE_MINUTES, or resume if paused. Read every
// 50 ms; a press must read the same twice in a row to count.
static void button_poll(uint32_t now_ms)
{
    static uint32_t next_ms;
    static bool last, stable;
    if ((int32_t)(now_ms - next_ms) < 0) {
        return;
    }
    next_ms = now_ms + 50u;
    const bool now = button_pressed();
    if (now == last && now != stable) {
        stable = now;
        if (stable) {
            const uint32_t t = uptime_s();
            if (dns_engine_pause_left(t) == 0) {
                dns_engine_pause(BUTTON_PAUSE_MINUTES * 60u, t);
                printf("button: paused for %u minutes\n", BUTTON_PAUSE_MINUTES);
            } else {
                dns_engine_pause(0, t);
                printf("button: protection on\n");
            }
        }
    }
    last = now;
}

// The LED sits on the Wi-Fi chip, so only talk to it when it changes.
static void led_poll(uint32_t now_ms)
{
    static int shown = -1;
    int on;
    if (!net_is_up() || !flash_store_has_list()) {
        on = (int)(now_ms / 150u % 2u);
    } else if (dns_engine_pause_left(uptime_s()) != 0) {
        on = (int)(now_ms / 1000u % 2u);
    } else {
        on = 1;
    }
    if (on != shown) {
        shown = on;
        cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, on);
    }
}

// From the linker: the bottom of scratch bank X, the 8 KiB stack's end.
extern uint8_t __StackLimit[];

int main(void)
{
    // Core 1 has a stack of its own (dot.c), so its bank joins this one.
    // Past this limit the core faults (and the watchdog restarts the board)
    // instead of overwriting memory.
    __asm volatile("msr msplim, %0" : : "r"(__StackLimit));
    stdio_init_all();
    watchdog_enable(WATCHDOG_MS, true);
    printf("PicoAdBlocker %s\n", PICOADBLOCKER_VERSION);

    flash_store_init();

    if (cyw43_arch_init_with_country(
            CYW43_COUNTRY(WIFI_COUNTRY[0], WIFI_COUNTRY[1], 0)) != 0) {
        printf("Wi-Fi chip did not start\n");
        for (;;) {
            tight_loop_contents(); // the watchdog restarts us
        }
    }

    net_start(WIFI_SSID, WIFI_PASSWORD);
    if (!dns_server_start()) {
        printf("dns: out of memory\n");
        for (;;) {
            tight_loop_contents(); // the watchdog restarts us
        }
    }
    web_start();

    for (;;) {
        cyw43_arch_poll();
        const uint32_t now = uptime_ms();
        net_poll(now);
        const bool alive = dns_server_poll(now);
        const bool busy = updater_poll(now);
        button_poll(now);
        led_poll(now);
        if (alive) {
            watchdog_update();
        }
        if (!busy) {
            cyw43_arch_wait_for_work_until(
                make_timeout_time_ms(LOOP_MAX_SLEEP_MS));
        }
    }
}
