#include "status_page.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

bool html_escape(char *out, size_t cap, const char *in)
{
    size_t used = 0;
    for (; *in; ++in) {
        const char *rep;
        switch (*in) {
        case '&': rep = "&amp;"; break;
        case '<': rep = "&lt;"; break;
        case '>': rep = "&gt;"; break;
        case '"': rep = "&quot;"; break;
        case '\'': rep = "&#39;"; break;
        default: rep = NULL; break;
        }
        const size_t n = rep ? strlen(rep) : 1;
        if (used + n >= cap) {
            return false;
        }
        if (rep) {
            memcpy(out + used, rep, n);
        } else {
            out[used] = *in;
        }
        used += n;
    }
    out[used] = '\0';
    return true;
}

size_t status_page_render(char *out, size_t cap, const status_info_t *s)
{
    char ssid[32 * 6 + 1];
    if (!html_escape(ssid, sizeof ssid, s->ssid)) {
        return 0;
    }
    char rssi[16] = "-";
    if (s->have_rssi) {
        snprintf(rssi, sizeof rssi, "%" PRId32 " dBm", s->rssi);
    }
    const uint32_t t = s->uptime_s;

    const int n = snprintf(
        out, cap,
        "<!doctype html>"
        "<html><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<meta http-equiv=\"refresh\" content=\"5\">"
        "<title>PicoAdBlocker</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;margin:0;background:#f4f5f7;color:#202124}"
        "main{max-width:620px;margin:32px auto;padding:0 16px}"
        ".card{background:white;border:1px solid #ddd;border-radius:12px;padding:20px}"
        "h1{font-size:1.35rem;margin:0 0 18px}"
        "table{width:100%%;border-collapse:collapse}"
        "td{padding:8px 0;border-bottom:1px solid #eee}"
        "td:last-child{text-align:right;font-weight:600}"
        "small{display:block;margin-top:12px;color:#666;text-align:center}"
        "</style></head><body><main><div class=\"card\">"
        "<h1>PicoAdBlocker</h1>"
        "<table>"
        "<tr><td>Block list</td><td>not loaded</td></tr>"
        "<tr><td>Wi-Fi</td><td>%s</td></tr>"
        "<tr><td>Network</td><td>%s</td></tr>"
        "<tr><td>Signal</td><td>%s</td></tr>"
        "<tr><td>IP</td><td>%s</td></tr>"
        "<tr><td>Router</td><td>%s</td></tr>"
        "<tr><td>Router DNS</td><td>%s</td></tr>"
        "<tr><td>Uptime</td><td>%" PRIu32 "d %02" PRIu32 ":%02" PRIu32
        ":%02" PRIu32 "</td></tr>"
        "</table>"
        "<small>Pico 2 W · firmware %s</small>"
        "</div></main></body></html>",
        s->wifi_state, ssid, rssi, s->ip, s->gateway, s->dns,
        t / 86400u, t / 3600u % 24u, t / 60u % 60u, t % 60u, s->version);

    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}
