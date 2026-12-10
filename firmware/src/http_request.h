// The little of HTTP/1.x the status page needs: find the end of the request
// head and read the request line. No sockets here, so it is tested on the PC.
#pragma once

#include <stddef.h>

typedef enum {
    HTTP_REQ_INCOMPLETE, // the head has not ended yet
    HTTP_REQ_GET,        // a GET; path holds the target
    HTTP_REQ_BAD,        // not an HTTP request we can read
    HTTP_REQ_METHOD,     // valid, but not a method we serve
} http_req_t;

http_req_t http_parse_request(const char *buf, size_t len,
                              char *path, size_t path_cap);
