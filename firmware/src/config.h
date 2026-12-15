// Which list the board downloads, and how often.
#pragma once

// HaGeZi's "Wildcard Domains" lists, straight from their repository:
//   pro-onlydomains.txt        Multi PRO, about 240,000 names (recommended)
//   pro.mini-onlydomains.txt   Multi PRO mini, a smaller cut of it
#define LIST_NAME "HaGeZi Multi PRO"
#define LIST_HOST "raw.githubusercontent.com"
#define LIST_PATH "/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"

// An update runs at boot, then once a day. After a failure it runs again
// in 10 minutes: after a power cut the board is often up before the
// router's internet link. A failure costs little, as most come before the
// download (no route, DNS, TLS); a new list published mid-update is rare.
#define UPDATE_EVERY_HOURS 24u
#define UPDATE_RETRY_MINUTES 10u
