# Host build of the shared C code, the firmware modules that need no SDK,
# and their tests. The firmware itself builds with CMake under firmware/.
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=c11
COMMON := common/crc32.c common/hash64.c common/list_lookup.c common/list_verify.c

build/list_check: tools/list_check.c tools/sha256.c $(COMMON) common/*.h
	@mkdir -p build
	$(CC) $(CFLAGS) -Icommon -Itools -o $@ tools/list_check.c tools/sha256.c $(COMMON)

FW := firmware/src/http_request.c firmware/src/status_page.c

build/fw_check: tests/fw_check.c $(FW) firmware/src/*.h
	@mkdir -p build
	$(CC) $(CFLAGS) -Icommon -Ifirmware/src -o $@ tests/fw_check.c $(FW)

# libFuzzer targets for the list checks and the HTTP request parser
# (need clang).
build/fuzz_list: tests/fuzz_list.c $(COMMON) common/*.h
	@mkdir -p build
	clang -O1 -g -fsanitize=fuzzer,address,undefined -Icommon -o $@ tests/fuzz_list.c $(COMMON)

build/fuzz_http: tests/fuzz_http.c firmware/src/http_request.c firmware/src/http_request.h
	@mkdir -p build
	clang -O1 -g -fsanitize=fuzzer,address,undefined -Ifirmware/src -o $@ tests/fuzz_http.c firmware/src/http_request.c

test: build/list_check build/fw_check
	python3 -m unittest discover -s tests -v

clean:
	rm -rf build

.PHONY: test clean
