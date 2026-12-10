#include "pages.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "rules.h"

// Used inside printf formats, so a literal percent sign is written %%.
#define STYLE                                                                  \
    "<style>"                                                                  \
    "body{font-family:system-ui,sans-serif;margin:0;background:#f4f5f7;"       \
    "color:#202124}"                                                           \
    "main{max-width:620px;margin:32px auto;padding:0 16px}"                    \
    ".card{background:white;border:1px solid #ddd;border-radius:12px;"         \
    "padding:20px}"                                                            \
    "h1{font-size:1.35rem;margin:0 0 18px}h2{font-size:1.1rem;margin:24px 0 8px}" \
    "table{width:100%%;border-collapse:collapse}"                               \
    "td{padding:8px 0;border-bottom:1px solid #eee}"                           \
    "td:last-child{text-align:right;font-weight:600}"                          \
    ".on{color:#137333}.off{color:#b3261e}"                                    \
    "button{padding:12px;border:0;border-radius:8px;font-size:1rem;"           \
    "font-weight:600;cursor:pointer;background:#202124;color:white}"           \
    ".wide{width:100%%;margin-top:12px}"                                        \
    ".row{display:flex;gap:8px}.row form{flex:1;display:flex}"                 \
    ".row button{flex:1;margin-top:12px}.alt{background:#5f6368}"              \
    "li{overflow-wrap:anywhere;margin:8px 0}li form{display:inline}"           \
    "li button,input{padding:6px;margin:3px;font-size:.9rem}"                  \
    "small{color:#666}"                                                        \
    "</style>"

#define HEAD(title)                                                            \
    "<!doctype html><html><head><meta charset=\"utf-8\">"                      \
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"  \
    "<title>" title "</title>" STYLE

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    bool full;
} out_t;

static void put(out_t *o, const char *fmt, ...)
{
    if (o->full) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(o->buf + o->len, o->cap - o->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= o->cap - o->len) {
        o->full = true;
        return;
    }
    o->len += (size_t)n;
}

static size_t done(const out_t *o)
{
    return o->full ? 0 : o->len;
}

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

static void duration(char *out, size_t cap, uint32_t s)
{
    const uint32_t d = s / 86400u, h = s / 3600u % 24u, m = s / 60u % 60u;
    if (d) {
        snprintf(out, cap, "%" PRIu32 "d %" PRIu32 "h %" PRIu32 "m", d, h, m);
    } else if (h) {
        snprintf(out, cap, "%" PRIu32 "h %" PRIu32 "m", h, m);
    } else if (m) {
        snprintf(out, cap, "%" PRIu32 "m", m);
    } else {
        snprintf(out, cap, "%" PRIu32 "s", s);
    }
}

size_t page_status(char *buf, size_t cap, const status_info_t *s)
{
    out_t o = {buf, cap, 0, false};
    const dns_stats_t *st = s->stats;

    char ssid[32 * 6 + 1];
    if (!html_escape(ssid, sizeof ssid, s->ssid)) {
        return 0;
    }
    char rssi[16] = "-";
    if (s->have_rssi) {
        snprintf(rssi, sizeof rssi, "%" PRId32 " dBm", s->rssi);
    }
    char uptime[32];
    duration(uptime, sizeof uptime, s->uptime_s);

    const bool active = s->protection_on && s->can_block;
    char protection[48] = "BYPASS";
    if (active) {
        snprintf(protection, sizeof protection, "ACTIVE");
    } else if (s->pause_left_s) {
        char left[32];
        duration(left, sizeof left, s->pause_left_s + 59u); // round up
        snprintf(protection, sizeof protection, "PAUSED (%s left)", left);
    }
    // Blocked share in tenths of a percent, without floating point.
    const uint32_t permille =
        st->queries ? (uint32_t)((uint64_t)st->blocked * 1000u / st->queries)
                    : 0;

    put(&o, HEAD("PicoAdBlocker") "</head><body><main><div class=\"card\">"
            "<h1>PicoAdBlocker</h1><table>");
    put(&o, "<tr><td>Protection</td><td class=\"%s\">%s</td></tr>",
        active ? "on" : "off", protection);
    if (s->list_domains) {
        put(&o, "<tr><td>Block list</td><td>%" PRIu32 " domains</td></tr>",
            s->list_domains);
    } else {
        put(&o, "<tr><td>Block list</td><td>not loaded</td></tr>");
    }
    put(&o, "<tr><td>List sectors</td><td>%u / 512 valid</td></tr>",
        s->list_sectors_valid);
    put(&o,
        "<tr><td>Queries</td><td>%" PRIu32 "</td></tr>"
        "<tr><td>Blocked</td><td>%" PRIu32 " (%" PRIu32 ".%" PRIu32
        "%%)</td></tr>"
        "<tr><td>Forwarded</td><td>%" PRIu32 "</td></tr>"
        "<tr><td>Upstream replies</td><td>%" PRIu32 "</td></tr>"
        "<tr><td>Timeouts</td><td>%" PRIu32 "</td></tr>"
        "<tr><td>Rejected upstream</td><td>%" PRIu32 "</td></tr>"
        "<tr><td>DNS errors</td><td>%" PRIu32 "</td></tr>",
        st->queries, st->blocked, permille / 10u, permille % 10u,
        st->forwarded, st->replies, st->timeouts, st->rejected_upstream,
        st->errors);
    put(&o,
        "<tr><td>Wi-Fi</td><td>%s</td></tr>"
        "<tr><td>Network</td><td>%s</td></tr>"
        "<tr><td>Signal</td><td>%s</td></tr>"
        "<tr><td>IP</td><td>%s</td></tr>"
        "<tr><td>Upstream</td><td>%s</td></tr>"
        "<tr><td>Uptime</td><td>%s</td></tr></table>",
        s->wifi_state, ssid, rssi, s->ip, s->upstream, uptime);

    // On: pause or disable. Off or paused: one button to enable.
    if (s->protection_on) {
        put(&o,
            "<div class=\"row\">"
            "<form method=\"post\" action=\"/off?minutes=5\">"
            "<button>Pause 5 min</button></form>"
            "<form method=\"post\" action=\"/off?minutes=30\">"
            "<button>Pause 30 min</button></form>"
            "<form method=\"post\" action=\"/off?minutes=60\">"
            "<button>Pause 1 h</button></form></div>"
            "<form method=\"post\" action=\"/off\">"
            "<button class=\"wide alt\">Disable protection</button></form>");
    } else {
        put(&o, "<form method=\"post\" action=\"/on\">"
                "<button class=\"wide\">Enable protection</button></form>");
    }
    put(&o,
        "<p><a href=\"/rules\">Local rules and recently blocked</a></p>"
        "<small>Pico 2 W &middot; firmware %s</small>"
        "</div></main></body></html>",
        s->version);
    return done(&o);
}

// Names a local rule can hold; only these get an Allow button.
static bool rule_safe(const char *domain)
{
    for (; *domain; ++domain) {
        const char c = *domain;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '.')) {
            return false;
        }
    }
    return true;
}

static void rule_list(out_t *o, rule_type_t type)
{
    put(o, type == RULE_DENY ? "<h2>Blocked by you</h2><ul>"
                             : "<h2>Allowed by you</h2><ul>");
    bool any = false;
    for (size_t slot = 0; slot < RULES_CAPACITY; ++slot) {
        rule_type_t t;
        const char *name = rules_get(slot, &t);
        if (!name || t != type) {
            continue;
        }
        // Rule names hold only hostname characters: safe as they are.
        put(o,
            "<li>%s <form method=\"post\" action=\"/rules\">"
            "<input type=\"hidden\" name=\"domain\" value=\"%s\">"
            "<button name=\"rule\" value=\"remove\">Remove</button></form>"
            "</li>",
            name, name);
        any = true;
    }
    put(o, any ? "</ul>" : "<li>None</li></ul>");
}

size_t page_rules(char *buf, size_t cap, uint32_t now_s)
{
    static const char tail[] = "</ul></div></main></body></html>";
    out_t o = {buf, cap, 0, false};

    put(&o, HEAD("PicoAdBlocker rules")
            "</head><body><main><div class=\"card\">"
            "<p><a href=\"/\">&larr; Status</a></p><h1>Local rules</h1>"
            "<p>A rule covers the domain and its subdomains. Allow wins. "
            "Rules apply while protection is on and clear on restart.</p>"
            "<form method=\"post\" action=\"/rules\">"
            "<input name=\"domain\" required placeholder=\"example.com\" "
            "autocapitalize=\"off\" spellcheck=\"false\">"
            "<button name=\"rule\" value=\"deny\">Block</button>"
            "<button name=\"rule\" value=\"allow\">Allow</button></form>");
    rule_list(&o, RULE_DENY);
    rule_list(&o, RULE_ALLOW);
    put(&o, "<h2>Recently blocked</h2>"
            "<p><small>Since the last restart, newest first.</small></p><ul>");
    if (o.full) {
        return 0;
    }

    // Add rows while they fit, keeping room for the end of the page.
    static char name[6u * 253u + 1u]; // every byte escaped as &quot;
    static char row[6u * 253u + 253u + 400u];
    size_t shown = 0;
    const dns_blocked_t *e;
    for (; (e = dns_engine_recent(shown)) != NULL; ++shown) {
        char age[32];
        duration(age, sizeof age,
                 now_s >= e->last_seen_s ? now_s - e->last_seen_s : 0u);
        html_escape(name, sizeof name, e->domain); // always fits
        int n = snprintf(row, sizeof row,
                         "<li>%s <small>%" PRIu32 "&times;, %s ago%s</small>",
                         name, e->hits, age, e->via_cname ? ", via CNAME" : "");
        if (rule_safe(e->domain)) {
            n += snprintf(row + n, sizeof row - (size_t)n,
                          " <form method=\"post\" action=\"/rules\">"
                          "<input type=\"hidden\" name=\"domain\" value=\"%s\">"
                          "<button name=\"rule\" value=\"allow\">Allow</button>"
                          "</form>",
                          e->domain);
        }
        n += snprintf(row + n, sizeof row - (size_t)n, "</li>");
        if (o.len + (size_t)n + 64u + sizeof tail > o.cap) {
            break;
        }
        put(&o, "%s", row);
    }
    if (e) {
        put(&o, "<li><small>Older names not shown</small></li>");
    } else if (shown == 0) {
        put(&o, "<li>None yet</li>");
    }
    put(&o, "%s", tail);
    return done(&o);
}
