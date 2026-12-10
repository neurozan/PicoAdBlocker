// libFuzzer target: arbitrary bytes as an HTTP request head, the one input
// that comes straight from the network in phase 2.
//
//   make build/fuzz_http && build/fuzz_http -max_total_time=60
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "http_request.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // A heap copy of exactly `size` bytes, so ASan sees any read past it.
    char *buf = malloc(size ? size : 1);
    memcpy(buf, data, size);
    char path[128];
    if (http_parse_request(buf, size, path, sizeof path) == HTTP_REQ_GET &&
        (path[0] != '/' || strlen(path) >= sizeof path)) {
        abort();
    }
    free(buf);
    return 0;
}
