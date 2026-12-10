// The status page, rendered into a caller's buffer. No sockets and no SDK
// calls, so it is tested on the PC.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *version;
    uint32_t uptime_s;
    const char *wifi_state; // "connected", "wrong password", ...
    const char *ssid;
    bool have_rssi;
    int32_t rssi;
    const char *ip; // dotted quads, or "-"
    const char *gateway;
    const char *dns;
} status_info_t;

// Returns the page length, or 0 if it did not fit.
size_t status_page_render(char *out, size_t cap, const status_info_t *s);

// Escapes &, <, >, " and ' for HTML. Returns false if it did not fit.
bool html_escape(char *out, size_t cap, const char *in);
