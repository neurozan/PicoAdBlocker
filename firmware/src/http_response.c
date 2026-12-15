#include "http_response.h"

#include <string.h>

void http_response_init(http_response_t *r)
{
    memset(r, 0, sizeof *r);
}

static char lower(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static bool header_is(const char *line, size_t n, const char *name,
                      const char **value, size_t *value_len)
{
    const size_t k = strlen(name);
    if (n <= k || line[k] != ':') {
        return false;
    }
    for (size_t i = 0; i < k; ++i) {
        if (lower(line[i]) != name[i]) {
            return false;
        }
    }
    const char *v = line + k + 1;
    size_t vn = n - k - 1;
    while (vn && (*v == ' ' || *v == '\t')) {
        ++v;
        --vn;
    }
    while (vn && (v[vn - 1] == ' ' || v[vn - 1] == '\t')) {
        --vn;
    }
    *value = v;
    *value_len = vn;
    return true;
}

bool http_header(const char *head, size_t len, const char *name,
                 const char **value, size_t *value_len)
{
    for (size_t pos = 0; pos < len;) {
        const char *line = head + pos;
        const char *nl = memchr(line, '\n', len - pos);
        if (!nl) {
            break; // a line cut short is not a header
        }
        size_t n = (size_t)(nl - line);
        pos += n + 1;
        if (n && line[n - 1] == '\r') {
            --n;
        }
        if (header_is(line, n, name, value, value_len)) {
            return true;
        }
    }
    return false;
}

static bool parse_digits(const char *s, size_t n, uint32_t *out)
{
    if (n == 0 || n > 9) {
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        v = v * 10u + (uint32_t)(s[i] - '0');
    }
    *out = v;
    return true;
}

// Parses the complete head in r->head[0..r->head_len).
static bool parse_head(http_response_t *r)
{
    bool first = true;
    bool have_length = false;
    for (size_t pos = 0; pos < r->head_len;) {
        const char *line = r->head + pos;
        const char *nl = memchr(line, '\n', r->head_len - pos);
        size_t n = (size_t)(nl - line);
        pos += n + 1;
        if (n && line[n - 1] == '\r') {
            --n;
        }
        if (n == 0) {
            break; // the blank line
        }
        if (first) {
            // "HTTP/1.1 200 OK"
            uint32_t status;
            if (n < 12 || memcmp(line, "HTTP/1.", 7) != 0 || line[8] != ' ' ||
                !parse_digits(line + 9, 3, &status) ||
                (n > 12 && line[12] != ' ')) {
                return false;
            }
            r->status = (int)status;
            if (status != 200) {
                return false;
            }
            first = false;
            continue;
        }
        const char *v;
        size_t vn;
        if (header_is(line, n, "content-length", &v, &vn)) {
            if (!parse_digits(v, vn, &r->content_length)) {
                return false;
            }
            have_length = true;
        } else if (header_is(line, n, "transfer-encoding", &v, &vn)) {
            return false; // chunked or worse: not for us
        }
    }
    return !first && have_length;
}

size_t http_head_end(const char *buf, size_t len)
{
    for (size_t i = 0; i + 1 < len; ++i) {
        if (buf[i] == '\n' &&
            (buf[i + 1] == '\n' ||
             (buf[i + 1] == '\r' && i + 2 < len && buf[i + 2] == '\n'))) {
            return buf[i + 1] == '\n' ? i + 2 : i + 3;
        }
    }
    return 0;
}

http_resp_state_t http_response_feed(http_response_t *r, const uint8_t *data,
                                     size_t len,
                                     void (*body)(void *ctx,
                                                  const uint8_t *data,
                                                  size_t len),
                                     void *ctx)
{
    if (r->state == HTTP_RESP_HEAD && len) {
        const size_t room = sizeof r->head - r->head_len;
        const size_t take = len < room ? len : room;
        memcpy(r->head + r->head_len, data, take);
        const size_t before = r->head_len;
        r->head_len += take;
        const size_t end = http_head_end(r->head, r->head_len);
        if (!end) {
            if (r->head_len == sizeof r->head) {
                r->state = HTTP_RESP_ERROR;
            }
            return r->state;
        }
        // Body bytes that came with the head.
        const size_t used = end - before;
        data += used;
        len -= used;
        r->head_len = end;
        if (!parse_head(r)) {
            r->state = HTTP_RESP_ERROR;
            return r->state;
        }
        r->state = r->content_length ? HTTP_RESP_BODY : HTTP_RESP_DONE;
    }
    if (r->state == HTTP_RESP_BODY && len) {
        const uint32_t left = r->content_length - r->received;
        const size_t n = len < left ? len : left;
        r->received += (uint32_t)n;
        body(ctx, data, n);
        if (r->received == r->content_length) {
            r->state = HTTP_RESP_DONE;
        }
    }
    return r->state;
}
