# PicoAdBlocker

A DNS ad blocker for the Raspberry Pi Pico 2 W, using the
[HaGeZi](https://github.com/hagezi/dns-blocklists) lists.

The board runs on its own: it downloads the HaGeZi list over HTTPS at boot
and then at regular intervals, keeps it in flash and answers DNS for your network.
What it does not block goes encrypted (DNS over TLS) to Quad9.
No PC is needed once it is installed.

## Status

| Phase | What | Status |
|---|---|---|
| 1 | List format, lookup in C | done |
| 2 | Pico 2 W: Wi-Fi, DHCP | to be confirmed on the board |
| 3 | DNS from flash, pause, recently blocked, button | to be confirmed on the board |
| 4 | List downloaded by the board, status page | to be confirmed on the board |
| 5 | DNS over TLS, on the second core | to be confirmed on the board |

## Installing on the Pico 2 W

The firmware is built on your PC, because it carries your Wi-Fi password.
You need the [Pico SDK](https://github.com/raspberrypi/pico-sdk) 2.3.1
(with the `cyw43-driver`, `lwip`, `mbedtls` and `tinyusb` submodules),
`arm-none-eabi-gcc`, and mbedTLS 3.6.8, which fixes faults in the 3.6.6 that
comes with the SDK:

```
git clone --depth 1 -b mbedtls-3.6.8 https://github.com/Mbed-TLS/mbedtls.git
```

1. Copy `firmware/src/secrets.example.h` to `firmware/src/secrets.h` and
   fill in the network, the password and the country. The file is in
   `.gitignore`, so it never goes to GitHub. A value that breaks the rules
   (a password shorter than 8 characters, a country that is not two
   letters) stops the build.
2. Pick the list in `firmware/src/config.h`: PRO (the default) or PRO
   mini.
3. Build:
   ```
   cmake -S firmware -B build/firmware -G Ninja -DPICO_SDK_PATH=/path/to/pico-sdk -DPICO_MBEDTLS_PATH=/path/to/mbedtls
   ninja -C build/firmware
   ```
4. Plug the Pico into USB while holding the **BOOTSEL** button and copy
   `build/firmware/picoadblocker.uf2` to the drive that appears.

The board joins WPA2 networks (or open ones). A WPA3-only router needs its
WPA2/WPA3 mixed mode.

Give the Pico a fixed IP on the router (a DHCP reservation, name
`picoadblocker`) and set that IP as the DNS server in the router's DHCP,
or only on the devices you want to protect. The Pico asks the router for
the names of the home network and for the list's server, so the router
itself must not use the Pico as its DNS (the queries would go round in a
loop).

The Pico speaks IPv4 only. If the router also announces a DNS server over
IPv6 (RDNSS or DHCPv6), devices may use it instead of the Pico, and then
nothing is blocked. Turn that announcement off on the router, or turn off
IPv6 on the local network. Devices and apps with a DNS of their own (DNS
over HTTPS or TLS, or a fixed server such as 8.8.8.8) do not go through
the Pico either.

## DNS over TLS

Queries the board does not block go to Quad9 (9.9.9.9, then
149.112.112.112) over one encrypted connection, opened when needed. The
resolver's certificate is checked as the list server's is. If neither
address answers, clients get an error at once for 5 seconds, then the board
tries again: queries never go out in the clear instead. If the connection
closes, the queries still waiting go again on the next one.

Names of the home network always go to the router: those without a dot,
those under `.lan`, `.home` and the like (`LOCAL_DOMAINS`), and the reverse
names of private addresses. The resolver never sees them.

The encryption runs on the second core, so DNS keeps answering during the
seconds the first connection takes. The list download still runs on the
first core, and still holds DNS up while it connects.

To use another resolver, or the router for everything (`DNS_OVER_TLS 0`),
edit `firmware/src/config.h`. A resolver whose certificate does not come
from DigiCert also needs its CA's root in `firmware/src/ca_roots.c`.

## The list

The board downloads the list from `raw.githubusercontent.com` at boot,
then every `UPDATE_EVERY_MINUTES` (`firmware/src/config.h`): 30 in this test
version, 1440 (once a day) for normal use. After a failure it tries again in 10 minutes (after a
power cut the board is often up before the router has internet); if names
had started to arrive, each wait doubles, up to 6 hours.
The certificate is
checked against the roots built into the firmware (the chain, the server
name and the certificate's allowed use); its dates are not, because the
board has no clock.

The flash holds two copies of the list. An update rebuilds the copy not in
use: it erases that copy's sectors one at a time (under a minute; DNS
waits about 50 ms during each sector), downloads the list once (4.8 MB) and writes each name to its
sector as it arrives. At the end it writes the new copy's header and
checks it and the CRC of every sector; only then is the new copy the one
in use. Until then, and after a failure or a power cut, the old copy keeps
blocking.

Sectors already blank are not erased again: after a first attempt without
internet, the next ones erase nothing. Each update, the one at boot
included, erases the other copy once, so each sector is erased once every
two updates.

A new board blocks nothing until its first update finishes (about a
minute); until then the LED blinks fast and the page says so. The same
happens once when a new firmware version changes the format or the place
of the list in flash.

## Using it

**Status page:** open `http://192.168.1.50/` (the board's IP). It is plain
text, read only, and shows the version, the uptime, the pause, the list
(version and domains), the last and next update, the DNS counters, the
resolver, the Wi-Fi, how much of each core's stack and of the heap has been
used and the recently blocked domains (not which device asked; anyone on
the local network can open the page). It answers only by IP: opened through a name, it
asks you to use the IP (this shuts out outside pages that point a name at
the board).

**BOOTSEL button:** a press pauses blocking for 15 minutes; another press
resumes it.

**LED:** on, protecting; slow blink, paused; fast blink, no network or no
list yet.

To test the blocking:

```
dig @192.168.1.50 app-measurement.com      # on the list: NXDOMAIN
dig @192.168.1.50 +tcp github.com          # over TCP: the resolver's answer
dig @192.168.1.50 +tcp +keepopen github.com A github.com AAAA
                                           # two queries, one connection
```

Over TCP the board serves one client at a time and answers, in order, every
query it sends on the same connection (glibc sends A and AAAA together).
It closes the connection when the client closes it, or 2 seconds after the
last answer. Clients seldom use TCP other than after a truncated UDP answer.

The pause, the counters and the recently blocked list are cleared on
restart; the list is not.

## List format

The details are in [`common/list_format.h`](common/list_format.h) and
[`common/list_build.h`](common/list_build.h).

- **In flash** (4 MiB): the firmware (up to 756 KiB) and two copies of
  1.6 MiB, each with one header sector and 416 data sectors of 4 KiB. The
  last sector is left free: flashing a UF2 erases it (erratum RP2350-E10).
  The top 24 bits of a domain's hash pick its sector; the sector keeps the
  low 40 bits, in 5 bytes, in the list's order, and a lookup reads them
  all. A sector holds up to 819 domains; if the list ever grows enough to
  fill one, the extra domains are left out and the page says how many. The
  header holds, for each sector, how many domains it has and a CRC-32. A
  copy is used only if its header and every sector check out; otherwise
  the other copy is.
- **Hash:** FNV-1a 64 reading the name from right to left, with the
  MurmurHash3 finalizer. A single pass over the name gives the hashes of
  all its parent domains.
- **Accepted lines:** one domain per line, with two or more labels of
  `a-z 0-9 - _`; everything else (comments, lines longer than 255 bytes,
  malformed names) is skipped.

With the list of 15 December 2026:

| List | Domains | Average per sector | Fullest sector |
|---|---|---|---|
| PRO | 238,408 | 573 / 819 | 643 / 819 |

## On the PC

```
make test                     # tests (Python + C, with sanitizers)
make fuzz                     # fuzzers (needs clang), for example:
build/fuzz_build -max_total_time=60
```

The tests compare the board's builder
([`list_build.c`](common/list_build.c)) with a Python version
([`tests/reference.py`](tests/reference.py)), byte for byte, with the list
cut into pieces of many sizes, as the network delivers it. DNS over TCP
([`dns_tcp.c`](firmware/src/dns_tcp.c)) runs against a fake of lwIP's TCP
API ([`tests/fake/`](tests/fake)), with the test playing both the client
and the router.

DNS over TLS is tested end to end ([`tests/test_dot.py`](tests/test_dot.py)):
the firmware's DNS code runs on the PC, with the second core as a thread
([`tests/pc/`](tests/pc)), between a router and a resolver that closes,
stalls, sends garbage or shows the wrong certificate. It needs OpenSSL and
mbedTLS (`make test PICO_MBEDTLS_PATH=/path/to/mbedtls`), and is skipped
without it.

## Layout

```
common/      the list: building, checking and lookup (C, no SDK)
firmware/    Pico SDK project for the Pico 2 W
tests/       tests and fuzzers
```

## License

GPL-3.0 (see [`LICENSE`](LICENSE)), the same as the
[HaGeZi](https://github.com/hagezi/dns-blocklists) lists the board
downloads.
