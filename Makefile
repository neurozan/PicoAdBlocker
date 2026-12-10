# Host build of the shared C code, the firmware modules that need no SDK,
# and their tests. The firmware itself builds with CMake under firmware/.
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=c11
COMMON := common/crc32.c common/hash64.c common/list_lookup.c common/list_verify.c

build/list_check: tools/list_check.c tools/sha256.c $(COMMON) common/*.h
	@mkdir -p build
	$(CC) $(CFLAGS) -Icommon -Itools -o $@ tools/list_check.c tools/sha256.c $(COMMON)

# Firmware modules that need no SDK, built and tested on the PC with the
# sanitizers on.
FW := firmware/src/http_request.c firmware/src/pages.c firmware/src/web.c \
      firmware/src/dns_engine.c firmware/src/dns_protocol.c firmware/src/rules.c
SAN := -fsanitize=address,undefined -fno-sanitize-recover=all
FW_DEPS := $(FW) $(COMMON) firmware/src/*.h common/*.h

build/fw_check: tests/fw_check.c $(FW_DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Icommon -Ifirmware/src -o $@ tests/fw_check.c $(FW) $(COMMON)

build/test_engine: tests/test_engine.c $(FW_DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Icommon -Ifirmware/src -o $@ tests/test_engine.c $(FW) $(COMMON)

build/test_dns_protocol: tests/test_dns_protocol.c $(FW_DEPS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SAN) -Icommon -Ifirmware/src -o $@ tests/test_dns_protocol.c firmware/src/dns_protocol.c common/hash64.c

# libFuzzer targets (need clang): list checks, HTTP requests, DNS packets
# and CNAME chains (the last two from the ESP32 project).
FUZZ := clang -O1 -g -fsanitize=fuzzer,address,undefined -Icommon -Ifirmware/src

build/fuzz_list: tests/fuzz_list.c $(COMMON) common/*.h
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_list.c $(COMMON)

build/fuzz_http: tests/fuzz_http.c $(FW_DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_http.c firmware/src/http_request.c

build/fuzz_dns_protocol: tests/fuzz_dns_protocol.c $(FW_DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_dns_protocol.c firmware/src/dns_protocol.c common/hash64.c

build/fuzz_cname_chain: tests/fuzz_cname_chain.c $(FW_DEPS)
	@mkdir -p build
	$(FUZZ) -o $@ tests/fuzz_cname_chain.c firmware/src/dns_protocol.c common/hash64.c

test: build/list_check build/fw_check build/test_engine build/test_dns_protocol
	python3 -m unittest discover -s tests -v

clean:
	rm -rf build

.PHONY: test clean
