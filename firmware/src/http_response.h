// Reads an HTTP/1.1 response as it streams in: the status line, the
// Content-Length header, then the body. Just enough for a static file from
// raw.githubusercontent.com, which always sends a Content-Length; a chunked
// body is refused, and so is any status but 200 (r->status says which).
// No sockets, so it is tested on the PC.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HTTP_RESPONSE_HEAD_MAX 4096u // GitHub sends about 1.2 KiB

typedef enum {
    HTTP_RESP_HEAD = 0, // still reading the head
    HTTP_RESP_BODY,     // head read; body bytes are being passed on
    HTTP_RESP_DONE,     // the whole body arrived
    HTTP_RESP_ERROR,    // not a 200 response we can use
} http_resp_state_t;

typedef struct {
    http_resp_state_t state;
    int status;
    uint32_t content_length;
    uint32_t received; // body bytes so far
    size_t head_len;
    char head[HTTP_RESPONSE_HEAD_MAX];
} http_response_t;

void http_response_init(http_response_t *r);

// Also for the status page's requests:
// The length of the head in buf[0..len), up to and including its blank
// line; 0 if the blank line has not come yet.
size_t http_head_end(const char *buf, size_t len);
// Finds header `name` (lowercase) in a head, case-insensitively, and gives
// its value without surrounding blanks. Only whole lines count: a line cut
// short by a full buffer is not read.
bool http_header(const char *head, size_t len, const char *name,
                 const char **value, size_t *value_len);

// Takes the next bytes. Body bytes in them are handed to `body`, at most
// once per feed and never past Content-Length.
http_resp_state_t http_response_feed(http_response_t *r, const uint8_t *data,
                                     size_t len,
                                     void (*body)(void *ctx,
                                                  const uint8_t *data,
                                                  size_t len),
                                     void *ctx);

