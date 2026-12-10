#include "http_request.h"

#include <string.h>

static const char *find_head_end(const char *buf, size_t len)
{
    for (size_t i = 0; i + 1 < len; ++i) {
        if (buf[i] == '\n' &&
            (buf[i + 1] == '\n' ||
             (buf[i + 1] == '\r' && i + 2 < len && buf[i + 2] == '\n'))) {
            return buf + i;
        }
    }
    return NULL;
}

http_req_t http_parse_request(const char *buf, size_t len,
                              char *path, size_t path_cap)
{
    if (!find_head_end(buf, len)) {
        return HTTP_REQ_INCOMPLETE;
    }

    // METHOD SP TARGET SP HTTP/1.x
    const char *line_end = memchr(buf, '\n', len);
    size_t line_len = (size_t)(line_end - buf);
    if (line_len > 0 && buf[line_len - 1] == '\r') {
        --line_len;
    }
    const char *sp1 = memchr(buf, ' ', line_len);
    if (!sp1) {
        return HTTP_REQ_BAD;
    }
    const char *target = sp1 + 1;
    const char *sp2 = memchr(target, ' ', line_len - (size_t)(target - buf));
    if (!sp2) {
        return HTTP_REQ_BAD;
    }
    const size_t target_len = (size_t)(sp2 - target);
    const size_t version_len = line_len - (size_t)(sp2 + 1 - buf);
    if (version_len != 8 || memcmp(sp2 + 1, "HTTP/1.", 7) != 0 ||
        (sp2[8] != '0' && sp2[8] != '1') ||
        target_len == 0 || target[0] != '/' || target_len >= path_cap) {
        return HTTP_REQ_BAD;
    }
    for (size_t i = 0; i < target_len; ++i) {
        if (target[i] <= ' ' || target[i] > '~') {
            return HTTP_REQ_BAD;
        }
    }

    const size_t method_len = (size_t)(sp1 - buf);
    if (method_len != 3 || memcmp(buf, "GET", 3) != 0) {
        return method_len > 0 ? HTTP_REQ_METHOD : HTTP_REQ_BAD;
    }
    memcpy(path, target, target_len);
    path[target_len] = '\0';
    return HTTP_REQ_GET;
}
