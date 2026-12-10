# Host build of the shared C code and its tests. The firmware has its own
# CMake build under firmware/ (Pico SDK).
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=c11
COMMON := common/hash64.c common/list_lookup.c common/list_verify.c

build/list_check: tools/list_check.c tools/sha256.c $(COMMON) common/*.h
	@mkdir -p build
	$(CC) $(CFLAGS) -Icommon -Itools -o $@ tools/list_check.c tools/sha256.c $(COMMON)

# libFuzzer target for the sector and manifest checks (needs clang).
build/fuzz_list: tests/fuzz_list.c $(COMMON) common/*.h
	@mkdir -p build
	clang -O1 -g -fsanitize=fuzzer,address,undefined -Icommon -o $@ tests/fuzz_list.c $(COMMON)

test: build/list_check
	python3 -m unittest discover -s tests -v

clean:
	rm -rf build

.PHONY: test clean
