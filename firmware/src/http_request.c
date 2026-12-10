#include "http_request.h"

#include <string.h>

// Length of the head including its blank line, or 0 if it has not ended.
static size_t head_length(const char *buf, size_t len)
{
    for (size_t i = 0; i + 1 < len; ++i) {
        if (buf[i] != '\n') {
            continue;
        }
        if (buf[i + 1] == '\n') {
            return i + 2;
        }
        if (buf[i + 1] == '\r' && i + 2 < len && buf[i + 2] == '\n') {
            return i + 3;
        }
    }
    return 0;
}

static char lower(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

// If line[0..n) is "<name>:<value>", returns the value without surrounding
// spaces. name is lowercase.
static bool header_value(const char *line, size_t n, const char *name,
                         const char **value, size_t *value_len)
{
    const size_t name_len = strlen(name);
    if (n <= name_len || line[name_len] != ':') {
        return false;
    }
    for (size_t i = 0; i < name_len; ++i) {
        if (lower(line[i]) != name[i]) {
            return false;
        }
    }
    const char *v = line + name_len + 1;
    size_t vn = n - name_len - 1;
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

static bool parse_request_line(const char *line, size_t n,
                               http_request_t *req, bool *known_method)
{
    const char *sp1 = memchr(line, ' ', n);
    if (!sp1 || sp1 == line) {
        return false;
    }
    const char *target = sp1 + 1;
    const char *sp2 = memchr(target, ' ', n - (size_t)(target - line));
    if (!sp2) {
        return false;
    }
    const size_t target_len = (size_t)(sp2 - target);
    const size_t version_len = n - (size_t)(sp2 + 1 - line);
    if (version_len != 8 || memcmp(sp2 + 1, "HTTP/1.", 7) != 0 ||
        (sp2[8] != '0' && sp2[8] != '1') || target_len == 0 ||
        target[0] != '/' || target_len >= sizeof req->path) {
        return false;
    }
    for (size_t i = 0; i < target_len; ++i) {
        if (target[i] <= ' ' || target[i] > '~') {
            return false;
        }
    }
    memcpy(req->path, target, target_len);
    req->path[target_len] = '\0';

    const size_t method_len = (size_t)(sp1 - line);
    req->post = method_len == 4 && memcmp(line, "POST", 4) == 0;
    *known_method = req->post || (method_len == 3 && !memcmp(line, "GET", 3));
    return true;
}

http_req_t http_parse_request(const char *buf, size_t len,
                              http_request_t *req)
{
    memset(req, 0, sizeof *req);
    const size_t head = head_length(buf, len);
    if (!head) {
        return HTTP_REQ_INCOMPLETE;
    }

    size_t content_length = 0;
    bool known_method = false;
    bool first = true;
    for (size_t pos = 0; pos < head;) {
        const char *line = buf + pos;
        const char *nl = memchr(line, '\n', head - pos);
        size_t n = (size_t)(nl - line);
        pos += n + 1;
        if (n && line[n - 1] == '\r') {
            --n;
        }
        if (first) {
            if (!parse_request_line(line, n, req, &known_method)) {
                return HTTP_REQ_BAD;
            }
            first = false;
            continue;
        }

        const char *v;
        size_t vn;
        if (header_value(line, n, "content-length", &v, &vn)) {
            if (vn == 0 || vn > 4) {
                return HTTP_REQ_BAD;
            }
            content_length = 0;
            for (size_t i = 0; i < vn; ++i) {
                if (v[i] < '0' || v[i] > '9') {
                    return HTTP_REQ_BAD;
                }
                content_length = content_length * 10 + (size_t)(v[i] - '0');
            }
            if (content_length > HTTP_BODY_MAX) {
                return HTTP_REQ_BAD;
            }
        } else if (header_value(line, n, "origin", &v, &vn)) {
            if (vn >= sizeof req->origin) {
                return HTTP_REQ_BAD;
            }
            memcpy(req->origin, v, vn);
            req->origin[vn] = '\0';
            req->has_origin = true;
        }
    }

    if (!known_method) {
        return HTTP_REQ_METHOD;
    }
    if (len - head < content_length) {
        return HTTP_REQ_INCOMPLETE;
    }
    req->body = buf + head;
    req->body_len = content_length;
    return HTTP_REQ_OK;
}

static bool copy_field(const char *src, size_t n, char *out, size_t cap)
{
    if (n == 0 || n >= cap) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        const char c = src[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) {
            return false;
        }
    }
    memcpy(out, src, n);
    out[n] = '\0';
    return true;
}

bool http_form_rule(const char *body, size_t len, char *domain,
                    size_t domain_cap, char *rule, size_t rule_cap)
{
    static const char k_domain[] = "domain=";
    static const char k_rule[] = "&rule=";
    if (len < sizeof k_domain - 1 ||
        memcmp(body, k_domain, sizeof k_domain - 1) != 0) {
        return false;
    }
    const char *value = body + sizeof k_domain - 1;
    const char *end = body + len;
    for (const char *p = value; p + sizeof k_rule - 1 <= end; ++p) {
        if (memcmp(p, k_rule, sizeof k_rule - 1) == 0) {
            const char *action = p + sizeof k_rule - 1;
            return copy_field(value, (size_t)(p - value), domain,
                              domain_cap) &&
                   copy_field(action, (size_t)(end - action), rule, rule_cap);
        }
    }
    return false;
}

bool http_pause_minutes(const char *path, uint32_t *minutes)
{
    static const char prefix[] = "/off?minutes=";
    if (strncmp(path, prefix, sizeof prefix - 1) != 0) {
        return false;
    }
    const char *digits = path + sizeof prefix - 1;
    uint32_t value = 0;
    for (const char *p = digits; *p; ++p) {
        if (*p < '0' || *p > '9' || value > 100000u) {
            return false;
        }
        value = value * 10u + (uint32_t)(*p - '0');
    }
    *minutes = value;
    return *digits != '\0';
}
