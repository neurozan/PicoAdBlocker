# Host build of the shared C code, the firmware modules that need no SDK,
# and their tests. The firmware itself builds with CMake under firmware/.
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=c11
SAN := -fsanitize=address,undefined -fno-sanitize-recover=all
COMMON := common/crc32.c common/hash64.c common/list_build.c \
          common/list_lookup.c common/list_verify.c
DEPS := $(COMMON) common/*.h firmware/src/*.h

# The board's list builder and lookups, run on the PC (tests/list_check.c).
build/list_check: tests/list_check.c $(DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Icommon -o $@ tests/list_check.c $(COMMON)

# Firmware modules that need no SDK, with the sanitizers on.
build/test_engine: tests/test_engine.c firmware/src/dns_engine.c firmware/src/dns_protocol.c $(DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Icommon -Ifirmware/src -o $@ tests/test_engine.c \
	    firmware/src/dns_engine.c firmware/src/dns_protocol.c $(COMMON)

build/test_dns_protocol: tests/test_dns_protocol.c firmware/src/dns_protocol.c $(DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Icommon -Ifirmware/src -o $@ tests/test_dns_protocol.c \
	    firmware/src/dns_protocol.c common/hash64.c

# DNS over TCP against a fake of lwIP's TCP API (tests/fake/), with the
# real engine.
build/test_dns_tcp: tests/test_dns_tcp.c firmware/src/dns_tcp.c firmware/src/dns_engine.c firmware/src/dns_protocol.c tests/fake/*/*.h $(DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Itests/fake -Icommon -Ifirmware/src -o $@ \
	    tests/test_dns_tcp.c firmware/src/dns_tcp.c firmware/src/dns_engine.c \
	    firmware/src/dns_protocol.c $(COMMON)

build/test_http_response: tests/test_http_response.c firmware/src/http_response.c $(DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Ifirmware/src -o $@ tests/test_http_response.c \
	    firmware/src/http_response.c

# libFuzzer targets (need clang): sectors and lookups, the list builder,
# HTTP response heads, DNS packets, CNAME chains and the DNS engine.
FUZZ := clang -O1 -g -fsanitize=fuzzer,address,undefined -Icommon -Ifirmware/src

build/fuzz_list: tests/fuzz_list.c $(DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_list.c $(COMMON)

build/fuzz_build: tests/fuzz_build.c $(DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_build.c $(COMMON)

build/fuzz_http_response: tests/fuzz_http_response.c firmware/src/http_response.c $(DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_http_response.c firmware/src/http_response.c

build/fuzz_dns_protocol: tests/fuzz_dns_protocol.c firmware/src/dns_protocol.c $(DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_dns_protocol.c firmware/src/dns_protocol.c common/hash64.c

build/fuzz_cname_chain: tests/fuzz_cname_chain.c firmware/src/dns_protocol.c $(DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_cname_chain.c firmware/src/dns_protocol.c common/hash64.c

build/fuzz_dns_engine: tests/fuzz_dns_engine.c firmware/src/dns_engine.c firmware/src/dns_protocol.c $(DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_dns_engine.c firmware/src/dns_engine.c \
	    firmware/src/dns_protocol.c $(COMMON)

test: build/list_check build/test_engine build/test_dns_protocol build/test_http_response \
      build/test_dns_tcp
	python3 -m unittest discover -s tests -v

fuzz: build/fuzz_list build/fuzz_build build/fuzz_http_response \
      build/fuzz_dns_protocol build/fuzz_cname_chain build/fuzz_dns_engine

clean:
	rm -rf build

.PHONY: test fuzz clean
