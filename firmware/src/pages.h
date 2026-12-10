// The web pages, rendered into a caller's buffer. No sockets and no SDK
// calls, so they are tested on the PC.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_engine.h"

typedef struct {
    const char *version;
    uint32_t uptime_s;
    // Protection
    bool protection_on; // on and not paused
    uint32_t pause_left_s;
    bool can_block; // the list or a deny rule is there
    // List
    uint32_t list_domains;
    unsigned list_sectors_valid;
    // DNS
    const dns_stats_t *stats;
    // Network
    const char *wifi_state;
    const char *ssid;
    bool have_rssi;
    int32_t rssi;
    const char *ip; // dotted quads, or "-"
    const char *upstream;
} status_info_t;

// Each returns the page length, or 0 if it did not fit.
size_t page_status(char *out, size_t cap, const status_info_t *s);

// The rules page: the form, the local rules and the recently blocked names
// (newest first). Rows that do not fit are left out, with a note.
size_t page_rules(char *out, size_t cap, uint32_t now_s);

// Escapes &, <, >, " and ' for HTML. Returns false if it did not fit.
bool html_escape(char *out, size_t cap, const char *in);
