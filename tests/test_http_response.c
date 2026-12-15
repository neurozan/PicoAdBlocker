// Tests firmware/src/http_response.c: the HTTP response parser the list
// download reads raw.githubusercontent.com with.
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "http_response.h"

typedef struct {
    char buf[8192];
    size_t len;
    int calls;
} sink_t;

static void take(void *ctx, const uint8_t *data, size_t len)
{
    sink_t *s = ctx;
    assert(len > 0 && s->len + len <= sizeof s->buf);
    memcpy(s->buf + s->len, data, len);
    s->len += len;
    ++s->calls;
}

// Feeds `text` in pieces of `step` bytes and returns the final state.
static http_resp_state_t run(http_response_t *r, sink_t *s, const char *text,
                             size_t step)
{
    http_response_init(r);
    memset(s, 0, sizeof *s);
    const size_t n = strlen(text);
    http_resp_state_t st = HTTP_RESP_HEAD;
    for (size_t pos = 0; pos < n; pos += step) {
        const size_t k = n - pos < step ? n - pos : step;
        st = http_response_feed(r, (const uint8_t *)text + pos, k, take, s);
    }
    return st;
}

static const char k_ok[] =
    "HTTP/1.1 200 OK\r\n"
    "Server: GitHub.com\r\n"
    "Content-Type: application/octet-stream\r\n"
    "content-length: 11\r\n"
    "Date: Thu, 10 Dec 2026 20:41:07 GMT\r\n"
    "\r\n"
    "hello world";

static void test_ok_in_any_pieces(void)
{
    for (size_t step = 1; step <= sizeof k_ok; ++step) {
        http_response_t r;
        sink_t s;
        assert(run(&r, &s, k_ok, step) == HTTP_RESP_DONE);
        assert(r.status == 200 && r.content_length == 11);
        assert(s.len == 11 && memcmp(s.buf, "hello world", 11) == 0);
    }
}

static void test_extra_bytes_after_body_are_ignored(void)
{
    http_response_t r;
    sink_t s;
    char text[512];
    snprintf(text, sizeof text, "%sTRAILING", k_ok);
    assert(run(&r, &s, text, 7) == HTTP_RESP_DONE);
    assert(s.len == 11);
}

static void test_bare_newlines(void)
{
    http_response_t r;
    sink_t s;
    assert(run(&r, &s, "HTTP/1.0 200\nContent-Length: 0\n\n", 3) ==
           HTTP_RESP_DONE);
    assert(r.status == 200 && s.calls == 0);
}

static void test_other_status_refused(void)
{
    http_response_t r;
    sink_t s;
    assert(run(&r, &s, "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\n"
                       "not found", 4) == HTTP_RESP_ERROR);
    assert(r.status == 404 && s.calls == 0);
    assert(run(&r, &s, "HTTP/1.1 301 Moved\r\nLocation: /x\r\n\r\n", 4) ==
           HTTP_RESP_ERROR);
    assert(r.status == 301);
}

static void test_refused_heads(void)
{
    static const char *bad[] = {
        // no Content-Length
        "HTTP/1.1 200 OK\r\n\r\nbody",
        // chunked
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
        "Content-Length: 4\r\n\r\nbody",
        // broken status lines
        "HTTP/2 200\r\nContent-Length: 1\r\n\r\nx",
        "HTTP/1.1 2000 OK\r\nContent-Length: 1\r\n\r\nx",
        "HTTP/1.1 20\r\nContent-Length: 1\r\n\r\nx",
        "HTTP/1.1 200OK\r\nContent-Length: 1\r\n\r\nx",
        "ICY 200 OK\r\nContent-Length: 1\r\n\r\nx",
        // broken lengths
        "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Length: 1x\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\nx",
        "HTTP/1.1 200 OK\r\nContent-Length: 9999999999\r\n\r\nx",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        http_response_t r;
        sink_t s;
        assert(run(&r, &s, bad[i], 5) == HTTP_RESP_ERROR);
        assert(s.calls == 0);
    }
}

static void test_head_too_long(void)
{
    static char text[HTTP_RESPONSE_HEAD_MAX + 64];
    strcpy(text, "HTTP/1.1 200 OK\r\nX: ");
    size_t n = strlen(text);
    memset(text + n, 'a', sizeof text - n - 1);
    http_response_t r;
    sink_t s;
    assert(run(&r, &s, text, 100) == HTTP_RESP_ERROR);
    // Further bytes change nothing.
    assert(http_response_feed(&r, (const uint8_t *)"\r\n\r\n", 4, take, &s) ==
           HTTP_RESP_ERROR);
}

static bool host_is(const char *head, const char *want)
{
    const char *v;
    size_t n;
    return http_header(head, strlen(head), "host", &v, &n) &&
           n == strlen(want) && memcmp(v, want, n) == 0;
}

// The status page's requests: its Host check rests on these.
static void test_request_head(void)
{
    static const char req[] = "GET / HTTP/1.1\r\n"
                              "User-Agent: x\r\n"
                              "HOST:  192.168.1.5 \r\n"
                              "\r\n";
    assert(http_head_end(req, strlen(req)) == strlen(req));
    assert(http_head_end(req, strlen(req) - 1) == 0);
    assert(http_head_end("GET /\n\n", 7) == 7);
    assert(host_is(req, "192.168.1.5"));
    // No Host at all, or one in the request line only.
    assert(!host_is("GET /host:192.168.1.5 HTTP/1.1\r\n\r\n", "192.168.1.5"));
    // A line cut short by a full buffer is not read: here it could have
    // been "192.168.1.5.example.com".
    assert(!host_is("GET / HTTP/1.1\r\nHost: 192.168.1.5", "192.168.1.5"));
    assert(!host_is("GET / HTTP/1.1\r\nHost: 192.168.1.50\r\n", "192.168.1.5"));
    assert(!host_is("GET / HTTP/1.1\r\nX-Host: 192.168.1.5\r\n", "192.168.1.5"));
}

int main(void)
{
    test_ok_in_any_pieces();
    test_extra_bytes_after_body_are_ignored();
    test_bare_newlines();
    test_other_status_refused();
    test_refused_heads();
    test_head_too_long();
    test_request_head();
    puts("http_response: ok");
    return 0;
}
