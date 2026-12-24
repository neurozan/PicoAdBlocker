// Which list the board downloads, and how often.
#pragma once

// HaGeZi's "Wildcard Domains" lists, straight from their repository:
//   pro-onlydomains.txt        Multi PRO, about 240,000 names (recommended)
//   pro.mini-onlydomains.txt   Multi PRO mini, a smaller cut of it
#define LIST_NAME "HaGeZi Multi PRO"
#define LIST_HOST "raw.githubusercontent.com"
#define LIST_PATH "/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"

// An update runs at boot, then every UPDATE_EVERY_MINUTES. After a failure
// it runs again in 10 minutes: after a power cut the board is often up before the
// router's internet link. A failure before any names arrived (no route,
// DNS, TLS) leaves nothing new to erase, so it always retries in 10
// minutes. After names arrived each wait doubles up to 6 hours: a failure
// that kept coming there would otherwise erase the copy every 10 minutes
// and wear the flash out in a few years.
//
// 30 is for testing the updates on the board: set it to 1440 (once a day) for
// normal use. Each one downloads some 5 MB and erases a whole copy.
#define UPDATE_EVERY_MINUTES 30u
#define UPDATE_RETRY_MINUTES 10u
#define UPDATE_RETRY_MAX_MINUTES 360u

// DNS over TLS: what the board does not block goes encrypted to a public
// resolver instead of the router. If none of the addresses answers, clients
// get an error: queries never go out in the clear instead. 0: everything
// goes to the router.
#ifndef DNS_OVER_TLS
#define DNS_OVER_TLS 1
#endif
// The resolver's addresses, tried in this order, and the name its
// certificate must carry. Quad9 also refuses malicious names itself. Its
// certificates come from DigiCert: another resolver may need its CA's root
// in ca_roots.c.
#define DOT_SERVER_IPS "9.9.9.9", "149.112.112.112"
#define DOT_SERVER_NAME "dns.quad9.net"
// These names always go to the router, which knows them: those without a
// dot, these domains (add your router's) and what is under them, and the
// reverse names of private addresses.
#define LOCAL_DOMAINS \
    "home.arpa", "lan", "home", "internal", "localdomain", "fritz.box", \
    "local", "localhost"
