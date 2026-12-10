#include "web.h"

#include <stdio.h>
#include <string.h>

#include "dns_engine.h"
#include "rules.h"

// The body is rendered after this much room, then the headers are written
// in front of it.
#define HEAD_ROOM 256u

static size_t response(char *out, size_t cap, const char *status,
                       const char *type, const char *location,
                       size_t body_len)
{
    char head[HEAD_ROOM];
    const int n = snprintf(head, sizeof head,
                           "HTTP/1.1 %s\r\n"
                           "Content-Type: %s\r\n"
                           "Content-Length: %u\r\n"
                           "%s%s%s"
                           "Cache-Control: no-store\r\n"
                           "Connection: close\r\n\r\n",
                           status, type, (unsigned)body_len,
                           location ? "Location: " : "",
                           location ? location : "", location ? "\r\n" : "");
    if (n <= 0 || (size_t)n >= sizeof head || (size_t)n + body_len > cap) {
        return 0;
    }
    memmove(out + n, out + HEAD_ROOM, body_len);
    memcpy(out, head, (size_t)n);
    return (size_t)n + body_len;
}

static size_t text(char *out, size_t cap, const char *status,
                   const char *message)
{
    const int n = snprintf(out + HEAD_ROOM, cap - HEAD_ROOM, "%s\n", message);
    if (n <= 0 || (size_t)n >= cap - HEAD_ROOM) {
        return 0;
    }
    return response(out, cap, status, "text/plain; charset=utf-8", NULL,
                    (size_t)n);
}

static size_t redirect(char *out, size_t cap, const char *location)
{
    return response(out, cap, "303 See Other", "text/plain", location, 0);
}

static size_t html(char *out, size_t cap, size_t body_len)
{
    return body_len ? response(out, cap, "200 OK", "text/html; charset=utf-8",
                               NULL, body_len)
                    : text(out, cap, "500 Internal Server Error",
                           "Page too large");
}

// Browsers send Origin on form posts. None (curl, scripts on the LAN) is
// accepted; any origin but this page's is refused. That stops cross-site
// form posts and DNS rebinding without sessions; open the page by its IP
// address to make changes.
static bool from_our_page(const http_request_t *req, const char *local_ip)
{
    return !req->has_origin ||
           (strncmp(req->origin, "http://", 7) == 0 &&
            strcmp(req->origin + 7, local_ip) == 0);
}

static size_t post_rules(const http_request_t *req, char *out, size_t cap)
{
    char domain[RULES_NAME_MAX + 2u];
    char action[8];
    if (!http_form_rule(req->body, req->body_len, domain, sizeof domain,
                        action, sizeof action)) {
        return text(out, cap, "400 Bad Request", "Invalid rule form");
    }
    rule_type_t type;
    if (strcmp(action, "deny") == 0) {
        type = RULE_DENY;
    } else if (strcmp(action, "allow") == 0) {
        type = RULE_ALLOW;
    } else if (strcmp(action, "remove") == 0) {
        type = RULE_NONE;
    } else {
        return text(out, cap, "400 Bad Request", "Unknown rule action");
    }
    switch (rules_set(domain, type)) {
    case RULES_OK:
        return redirect(out, cap, "/rules");
    case RULES_FULL:
        return text(out, cap, "400 Bad Request",
                    "Local rules are full; remove one first");
    case RULES_INVALID:
        break;
    }
    return text(out, cap, "400 Bad Request",
                "Enter a domain name like example.com, without a URL or "
                "wildcard");
}

size_t web_handle(http_req_t result, const http_request_t *req,
                  const web_env_t *env, char *out, size_t cap)
{
    if (cap <= HEAD_ROOM) {
        return 0;
    }
    switch (result) {
    case HTTP_REQ_INCOMPLETE: // the request did not fit
        return text(out, cap, "431 Request Header Fields Too Large",
                    "Request too large");
    case HTTP_REQ_BAD:
        return text(out, cap, "400 Bad Request", "Bad request");
    case HTTP_REQ_METHOD:
        return text(out, cap, "405 Method Not Allowed", "Method not allowed");
    case HTTP_REQ_OK:
        break;
    }

    char *body = out + HEAD_ROOM;
    const size_t body_cap = cap - HEAD_ROOM;
    if (!req->post) {
        if (strcmp(req->path, "/") == 0) {
            status_info_t info;
            env->status(&info);
            return html(out, cap, page_status(body, body_cap, &info));
        }
        if (strcmp(req->path, "/rules") == 0) {
            return html(out, cap, page_rules(body, body_cap, env->now_s));
        }
        return text(out, cap, "404 Not Found", "Not found");
    }

    if (!from_our_page(req, env->local_ip)) {
        char message[96];
        snprintf(message, sizeof message, "Open http://%s/ to make changes",
                 env->local_ip);
        return text(out, cap, "403 Forbidden", message);
    }
    uint32_t minutes;
    if (strcmp(req->path, "/on") == 0) {
        dns_engine_set_protection(true);
        return redirect(out, cap, "/");
    }
    if (strcmp(req->path, "/off") == 0) {
        dns_engine_set_protection(false);
        return redirect(out, cap, "/");
    }
    if (http_pause_minutes(req->path, &minutes)) {
        return dns_engine_pause(minutes, env->now_s)
            ? redirect(out, cap, "/")
            : text(out, cap, "400 Bad Request", "Pause for 1 to 1440 minutes");
    }
    if (strcmp(req->path, "/rules") == 0) {
        return post_rules(req, out, cap);
    }
    return text(out, cap, "404 Not Found", "Not found");
}
