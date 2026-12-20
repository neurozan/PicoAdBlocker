#include "updater.h"

#include <stdio.h>

#include "config.h"
#include "flash_store.h"
#include "https.h"
#include "list_build.h"
#include "net.h"
#include "uptime.h"

static list_build_t s_build; // about 110 KiB: a page per sector; counts too
// Written to the flash from here: word-aligned, like the builder's pages.
static uint8_t s_header[LIST_SECTOR_SIZE] __attribute__((aligned(4)));
static update_state_t s_state;
static const char *s_result; // of the last update, NULL before the first
static bool s_ok;
static uint32_t s_at_s, s_next_s;
static uint32_t s_retry_min = UPDATE_RETRY_MINUTES; // after the next failure

static void finish(bool ok, const char *result)
{
    const uint32_t now = uptime_s();
    // A failure before any data erased and wrote nothing, and the next try
    // will not either: 10 minutes. One after data backs off (config.h).
    uint32_t retry_min = UPDATE_RETRY_MINUTES;
    if (ok) {
        s_retry_min = UPDATE_RETRY_MINUTES;
    } else if (s_build.domains > 0) {
        retry_min = s_retry_min;
        s_retry_min = retry_min * 2u < UPDATE_RETRY_MAX_MINUTES
                          ? retry_min * 2u
                          : UPDATE_RETRY_MAX_MINUTES;
    }
    s_result = result;
    s_ok = ok;
    s_at_s = now;
    s_next_s = now + (ok ? 3600u * UPDATE_EVERY_HOURS : 60u * retry_min);
    s_state = UPDATE_WAITING;
    printf("update: %s (%lu names, %lu did not fit)\n", result,
           (unsigned long)s_build.domains, (unsigned long)s_build.dropped);
}

static void on_body(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    list_build_feed(&s_build, data, len);
}

static void on_done(void *ctx, https_result_t result)
{
    (void)ctx;
    if (result != HTTPS_OK) {
        finish(false, https_result_text(result));
        return;
    }
    // Ends a last line without a newline (an empty line is skipped), so
    // it counts before the check; the last partial pages are written only
    // for a list that passes.
    list_build_feed(&s_build, (const uint8_t *)"\n", 1);
    if (s_build.domains - s_build.dropped < LIST_MIN_COUNT) {
        finish(false, "not the list (too few names)");
        return;
    }
    list_build_end(&s_build);
    list_build_header(&s_build, flash_store_next_seq(), s_header);
    if (flash_store_commit(s_header)) {
        finish(true, "ok");
    } else {
        finish(false, "the flash did not take the list");
    }
}

bool updater_poll(uint32_t now_ms)
{
    static const https_handler_t handler = {
        .body = on_body,
        .done = on_done,
    };
    switch (s_state) {
    case UPDATE_WAITING:
        if (uptime_s() >= s_next_s && net_is_up()) {
            s_state = UPDATE_ERASING;
        }
        break;
    case UPDATE_ERASING:
        // Without the network the download would only fail: wait, and go
        // on from the same sector when it is back.
        if (!net_is_up()) {
            break;
        }
        // A sector per turn, so DNS is answered in between; one already
        // blank (the last attempt left it erased) is only read.
        if (flash_store_erase_next()) {
            return true;
        }
        list_build_begin(&s_build, flash_store_write);
        s_state = UPDATE_DOWNLOADING;
        https_get(&handler); // may call on_done at once
        break;
    case UPDATE_DOWNLOADING:
        https_poll(now_ms);
        break;
    }
    return false;
}

updater_status_t updater_status(void)
{
    return (updater_status_t){
        .state = s_state,
        .names = s_build.domains,
        .dropped = s_build.dropped,
        .result = s_result,
        .ok = s_ok,
        .at_s = s_at_s,
        .next_s = s_next_s,
    };
}
