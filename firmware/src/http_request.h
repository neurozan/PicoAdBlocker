// The little of HTTP/1.x the web page needs: the request line, two headers
// (Content-Length, Origin) and a short form body. No sockets here, so it is
// tested on the PC.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HTTP_PATH_MAX 128u
#define HTTP_ORIGIN_MAX 64u
#define HTTP_BODY_MAX 1024u

typedef enum {
    HTTP_REQ_INCOMPLETE, // head or body still arriving
    HTTP_REQ_OK,         // a GET or a POST, read whole
    HTTP_REQ_BAD,        // not an HTTP request we can read
    HTTP_REQ_METHOD,     // valid, but neither GET nor POST
} http_req_t;

typedef struct {
    bool post;
    char path[HTTP_PATH_MAX];    // target as sent, query included
    bool has_origin;
    char origin[HTTP_ORIGIN_MAX];
    const char *body; // inside the caller's buffer
    size_t body_len;
} http_request_t;

http_req_t http_parse_request(const char *buf, size_t len,
                              http_request_t *req);

// "domain=<name>&rule=<deny|allow|remove>", exactly as the page's forms
// send it. Names are plain hostnames, so there is no percent-decoding:
// anything encoded is refused.
bool http_form_rule(const char *body, size_t len, char *domain,
                    size_t domain_cap, char *rule, size_t rule_cap);

// "/off?minutes=<digits>"; the range is checked by the caller.
bool http_pause_minutes(const char *path, uint32_t *minutes);
