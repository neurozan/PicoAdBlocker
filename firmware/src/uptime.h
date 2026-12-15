// Time since boot, the one clock the board has (no RTC, no SNTP).
#pragma once

#include <stdint.h>

#include "pico/time.h"

// Wraps after 49 days: compare two values as (int32_t)(a - b), never a < b.
static inline uint32_t uptime_ms(void)
{
    return (uint32_t)(time_us_64() / 1000u);
}

// Does not wrap in the board's lifetime.
static inline uint32_t uptime_s(void)
{
    return (uint32_t)(time_us_64() / 1000000u);
}
