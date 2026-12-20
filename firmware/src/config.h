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
// router's internet link. A failure before any names arrived (no route,
// DNS, TLS) leaves nothing new to erase, so it always retries in 10
// minutes. After names arrived each wait doubles up to 6 hours: a failure
// that kept coming there would otherwise erase the copy every 10 minutes
// and wear the flash out in a few years.
#define UPDATE_EVERY_HOURS 24u
#define UPDATE_RETRY_MINUTES 10u
#define UPDATE_RETRY_MAX_MINUTES 360u
