// The web interface: routes a parsed request and writes the whole HTTP
// response (status line, headers, body). No sockets, so it is tested on
// the PC; http.c only moves the bytes.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "http_request.h"
#include "pages.h"

typedef struct {
    const char *local_ip; // forms must come from http://<local_ip>
    uint32_t now_s;
    void (*status)(status_info_t *info); // fills the status page
} web_env_t;

// Returns the response length, or 0 if it did not fit in cap.
size_t web_handle(http_req_t result, const http_request_t *req,
                  const web_env_t *env, char *out, size_t cap);
