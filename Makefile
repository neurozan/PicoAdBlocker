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
	$(CC) $(CFLAGS) $(SAN) -DDNS_OVER_TLS=0 -Itests/fake -Icommon -Ifirmware/src -o $@ \
	    tests/test_dns_tcp.c firmware/src/dns_tcp.c firmware/src/dns_engine.c \
	    firmware/src/dns_protocol.c $(COMMON)

build/test_http_response: tests/test_http_response.c firmware/src/http_response.c $(DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Ifirmware/src -o $@ tests/test_http_response.c \
	    firmware/src/http_response.c

# DNS over TLS end to end (tests/test_dot.py): the firmware's DNS code on
# sockets, with the real mbedTLS (PICO_MBEDTLS_PATH, as for the firmware).
# Without it, the test is skipped. `make test BOARD_SAN=-fsanitize=thread`
# after a clean looks for races between the two cores. `make clean` too when
# mbedTLS changes.
MBEDTLS_PATH ?= $(PICO_MBEDTLS_PATH)
BOARD_SAN ?= $(SAN)
BOARD_FLAGS := -O1 -g -std=gnu11 $(BOARD_SAN) -I. -Itests/pc -Icommon \
    -Ifirmware/src -I$(MBEDTLS_PATH)/include \
    -DMBEDTLS_CONFIG_FILE='"firmware/src/mbedtls_config.h"'
BOARD_SRC := tests/pc/board.c $(addprefix firmware/src/,dns_server.c \
    dns_tcp.c dot.c dot_tls.c dns_engine.c dns_protocol.c) $(COMMON)
BOARD_LIB := $(patsubst $(MBEDTLS_PATH)/library/%.c,build/mbedtls/%.o,\
    $(wildcard $(MBEDTLS_PATH)/library/*.c))
BOARD := $(if $(BOARD_LIB),build/board)
ifneq ($(MBEDTLS_PATH),)
ifeq ($(BOARD_LIB),)
$(error No mbedTLS in "$(MBEDTLS_PATH)")
endif
endif

build/mbedtls/%.o: $(MBEDTLS_PATH)/library/%.c firmware/src/mbedtls_config.h
	@mkdir -p build/mbedtls
	@$(CC) $(BOARD_FLAGS) -c -o $@ $<

build/certs/ca_roots.c: tests/make_certs.sh
	sh tests/make_certs.sh build/certs

build/board: $(BOARD_SRC) $(BOARD_LIB) build/certs/ca_roots.c tests/pc/*/*.h $(DEPS)
	$(CC) $(BOARD_FLAGS) -Wall -Wextra -Werror -o $@ $(BOARD_SRC) \
	    build/certs/ca_roots.c $(BOARD_LIB) -pthread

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
      build/test_dns_tcp $(BOARD)
	python3 -m unittest discover -s tests -v

fuzz: build/fuzz_list build/fuzz_build build/fuzz_http_response \
      build/fuzz_dns_protocol build/fuzz_cname_chain build/fuzz_dns_engine

clean:
	rm -rf build

.PHONY: test fuzz clean
