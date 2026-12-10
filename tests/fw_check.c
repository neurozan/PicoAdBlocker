// Host driver for the firmware modules that need no SDK, used by
// tests/test_firmware.py.
//
//   fw_check http < REQ       prints: result post path origin|- body
//   fw_check page SSID        renders the status page for this SSID
//   fw_check web REQ...       runs each request file through web.c, in
//                             order (state carries over), and prints each
//                             response followed by a line "=====".
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_engine.h"
#include "http_request.h"
#include "pages.h"
#include "web.h"

static const char *const k_results[] = {"incomplete", "ok", "bad", "method"};

static int http(void)
{
    static char buf[8192];
    const size_t len = fread(buf, 1, sizeof buf, stdin);
    http_request_t req;
    const http_req_t r = http_parse_request(buf, len, &req);
    printf("%s %s %s %s ", k_results[r], req.post ? "post" : "get",
           r == HTTP_REQ_OK ? req.path : "-",
           req.has_origin ? req.origin : "-");
    fwrite(req.body ? req.body : "", 1, req.body_len, stdout);
    putchar('\n');
    return 0;
}

static void fake_status(status_info_t *info)
{
    static dns_stats_t stats = {.queries = 2000, .blocked = 246};
    uint32_t left;
    *info = (status_info_t){
        .version = "test",
        .uptime_s = 90061, // 1d 1h 1m
        .protection_on = dns_engine_protection(100, &left),
        .pause_left_s = left,
        .can_block = true,
        .list_domains = 234808,
        .list_sectors_valid = 512,
        .stats = &stats,
        .wifi_state = "connected",
        .ssid = "Casa",
        .have_rssi = true,
        .rssi = -61,
        .ip = "192.168.1.50",
        .upstream = "192.168.1.1",
    };
}

static int page(const char *ssid)
{
    static char out[16384];
    status_info_t info;
    fake_status(&info);
    info.ssid = ssid;
    const size_t len = page_status(out, sizeof out, &info);
    if (!len) {
        return 1;
    }
    fwrite(out, 1, len, stdout);
    return 0;
}

static int web(int count, char **files)
{
    static char in[4096];
    static char out[16384];
    const web_env_t env = {
        .local_ip = "192.168.1.50",
        .now_s = 100,
        .status = fake_status,
    };
    for (int i = 0; i < count; ++i) {
        FILE *f = fopen(files[i], "rb");
        if (!f) {
            perror(files[i]);
            return 2;
        }
        const size_t len = fread(in, 1, sizeof in, f);
        fclose(f);
        http_request_t req;
        const http_req_t r = http_parse_request(in, len, &req);
        const size_t n = web_handle(r, &req, &env, out, sizeof out);
        fwrite(out, 1, n, stdout);
        puts("\n=====");
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "http") == 0) {
        return http();
    }
    if (argc == 3 && strcmp(argv[1], "page") == 0) {
        return page(argv[2]);
    }
    if (argc >= 3 && strcmp(argv[1], "web") == 0) {
        return web(argc - 2, argv + 2);
    }
    fprintf(stderr, "usage: fw_check http < REQ | page SSID | web REQ...\n");
    return 2;
}
