// The list download (config.h): an HTTPS GET over lwIP's altcp TLS layer
// (mbedTLS). The server's chain is checked against ca_roots.c and its name
// against LIST_HOST, which is resolved through the router like every other
// name the board forwards.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    HTTPS_OK = 0,      // the whole body arrived
    HTTPS_REFUSED,     // a status other than 200
    HTTPS_DNS_FAILED,
    HTTPS_CONNECT_FAILED, // TCP or TLS (certificate included)
    HTTPS_BAD_RESPONSE,
    HTTPS_TIMEOUT,
    HTTPS_NO_MEMORY,
} https_result_t;

typedef struct {
    // Body bytes in order, of a 200 response only.
    void (*body)(void *ctx, const uint8_t *data, size_t len);
    // Always called once, after the connection is gone. May start the next
    // request.
    void (*done)(void *ctx, https_result_t result);
    void *ctx;
} https_handler_t;

// Starts the download; call only when none is running. `done` may be
// called before this returns.
void https_get(const https_handler_t *h);

// Times out a request that stopped making progress. Call every loop turn.
void https_poll(uint32_t now_ms);

const char *https_result_text(https_result_t result);
