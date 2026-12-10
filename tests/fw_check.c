// Host driver for the firmware modules that need no SDK, used by
// tests/test_firmware.py.
//
//   fw_check http < REQ     prints the parse result and the path
//   fw_check page SSID      renders the status page for this SSID
#include <stdio.h>
#include <string.h>

#include "http_request.h"
#include "status_page.h"

static int http(void)
{
    static char buf[8192];
    const size_t len = fread(buf, 1, sizeof buf, stdin);
    char path[128] = "";
    static const char *names[] = {"incomplete", "get", "bad", "method"};
    printf("%s %s\n", names[http_parse_request(buf, len, path, sizeof path)],
           path);
    return 0;
}

static int page(const char *ssid)
{
    static char out[4096];
    const status_info_t info = {
        .version = "test",
        .uptime_s = 90061, // 1d 01:01:01
        .wifi_state = "connected",
        .ssid = ssid,
        .have_rssi = true,
        .rssi = -61,
        .ip = "192.168.1.50",
        .gateway = "192.168.1.1",
        .dns = "192.168.1.1",
    };
    const size_t len = status_page_render(out, sizeof out, &info);
    if (!len) {
        return 1;
    }
    fwrite(out, 1, len, stdout);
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
    fprintf(stderr, "usage: fw_check http < REQ | page SSID\n");
    return 2;
}
