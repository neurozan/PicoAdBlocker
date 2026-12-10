// libFuzzer target: arbitrary bytes as an HTTP request, and the form and
// pause parsers on whatever body and path come out. All of it comes from
// the network.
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
    http_request_t req;
    if (http_parse_request(buf, size, &req) == HTTP_REQ_OK) {
        if (req.path[0] != '/' || strlen(req.path) >= sizeof req.path ||
            req.body < buf || req.body + req.body_len > buf + size) {
            abort();
        }
        char domain[254], rule[8];
        if (http_form_rule(req.body, req.body_len, domain, sizeof domain,
                           rule, sizeof rule) &&
            (strlen(domain) >= sizeof domain || strlen(rule) >= sizeof rule)) {
            abort();
        }
        uint32_t minutes;
        (void)http_pause_minutes(req.path, &minutes);
    }
    free(buf);
    return 0;
}
