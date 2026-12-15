// libFuzzer target: arbitrary bytes as an HTTP response, fed in pieces the
// first byte chooses. The response comes over TLS from GitHub, but
// the parser must not trust it either.
//
//   make build/fuzz_http_response && build/fuzz_http_response -max_total_time=60
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "http_response.h"

static void take(void *ctx, const uint8_t *data, size_t len)
{
    uint32_t *total = ctx;
    volatile uint8_t sink = 0;
    for (size_t i = 0; i < len; ++i) {
        sink ^= data[i]; // ASan checks every byte handed out
    }
    (void)sink;
    *total += (uint32_t)len;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) {
        return 0;
    }
    const size_t step = (size_t)data[0] % 64u + 1u;
    ++data;
    --size;
    uint8_t *buf = malloc(size ? size : 1);
    memcpy(buf, data, size);
    static http_response_t r;
    http_response_init(&r);
    uint32_t total = 0;
    for (size_t pos = 0; pos < size; pos += step) {
        const size_t n = size - pos < step ? size - pos : step;
        (void)http_response_feed(&r, buf + pos, n, take, &total);
    }
    if (total != r.received || r.received > r.content_length ||
        (r.state == HTTP_RESP_DONE && r.received != r.content_length) ||
        r.head_len > sizeof r.head) {
        abort();
    }
    free(buf);
    return 0;
}
