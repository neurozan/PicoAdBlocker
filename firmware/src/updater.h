// Keeps the list in the flash up to date with the one in config.h: at boot,
// then every UPDATE_EVERY_HOURS; UPDATE_RETRY_MINUTES after a failure.
//
// An update rebuilds the copy of the list not in use (flash_store.h): it
// erases its sectors, one per loop turn, so DNS keeps being answered in
// between; downloads the list once, writing each name as it arrives
// (common/list_build.h); then writes the header and, if the copy then
// checks out (header and every sector), makes it the one in use. Until
// then the old copy answers, whatever happens.
#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool running;       // an update is under way
    bool erasing;       // and still erasing, before the download
    uint32_t names;     // names read so far
    uint32_t dropped;   // of those, how many found their sector full
    bool done;          // an update has finished since boot
    bool ok;            // and it succeeded
    const char *result; // "ok", or why it failed
    uint32_t at_s;      // when it finished (uptime)
    uint32_t next_s;    // when the next one starts (uptime)
} updater_status_t;

// Call on every turn of the main loop. True while there is more to do at
// once (erasing): the loop should not sleep before the next turn.
bool updater_poll(uint32_t now_ms);

const updater_status_t *updater_status(void);
