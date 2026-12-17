# snicholls-crypto
#
# The library is header-only (include/snicholls/crypto/*.hpp). CMake is the
# build; this is the short way to drive it, with the same gates CI runs.
#
#   make test            configure, build, run every CTest (unit, demo, boundary)
#   make test-werror     the same with warnings as errors, as CI does
#   make asan            Address + UB sanitizers
#   make docs            Doxygen, warnings as errors; opens nothing, writes build-docs/docs/html
#   make check           the static checks CI runs first: version, mirror, nothing private
#   make ubuntu          the full suite on Ubuntu 24.04 and 26.04 in Docker, GCC 13 and 15, Clang 18 and 21,
#                        sanitizers and the Valgrind secret-marking check (scripts/test_ubuntu.sh);
#                        make ubuntu UBUNTU_FLAGS=--arm64 adds ARM64 GCC 13 (emulated on x86-64: slow)
#   make oracles         the differential gate in the oracle image (docker/oracles): every fixture under
#                        tests/fixtures/oracles regenerated from the pinned oracles, then replayed
#                        (scripts/oracles/test.sh; scripts/generate_oracle_fixtures.py to rewrite them)
#   make fuzz            the differential fuzz harness (fuzz/) in the oracle image, 30 seconds a target
#                        (fuzz/run.sh; fuzz/run.sh 3600 for an hour each)
#   make single-include  single_include/snicholls_crypto.hpp, the whole library (core included) in one file, for this
#                        commit (git-ignored; each release attaches its own; every build also compiles one)
#   make compare         the library timed beside libsecp256k1, libsodium, OpenSSL and liboqs in the oracle image,
#                        results written to COMPARISON.md (compare/run.sh)
#   make benchmarks      every benchmark in Release, results written to BENCHMARKS.md
#                        (scripts/benchmarks_md.py; --filter for one file)
#   make demos           build and run every demo, output shown (scripts/run_demos.sh --all;
#                        scripts/run_demos.sh ecdsa for one)
#   make clean
#
#   make test CXX=clang++      any target with a different compiler
#   make test BUILD=build-x    any target in a different build directory

CXX      ?= c++
BUILD    ?= build
CONFIG   ?= Release
CMAKE_FLAGS ?=
UBUNTU_FLAGS ?=

.PHONY: all test test-werror asan docs check ubuntu oracles fuzz single-include demos benchmarks compare clean

all: test

check:
	python3 scripts/check_version.py
	python3 scripts/check_mirror.py
	python3 scripts/check_public.py --commits
	python3 third_party/tooling/scripts/check_pins.py

$(BUILD)/CMakeCache.txt:
	cmake -B $(BUILD) -DCMAKE_BUILD_TYPE=$(CONFIG) -DCMAKE_CXX_COMPILER=$(CXX) $(CMAKE_FLAGS)

test: check $(BUILD)/CMakeCache.txt
	cmake --build $(BUILD) --parallel
	ctest --test-dir $(BUILD) --output-on-failure

test-werror:
	$(MAKE) test BUILD=build-werror CMAKE_FLAGS="-DSNICHOLLS_CRYPTO_WERROR=ON"

asan:
	$(MAKE) test BUILD=build-asan CONFIG=RelWithDebInfo \
	    CMAKE_FLAGS="-DSNICHOLLS_CRYPTO_WERROR=ON -DSNICHOLLS_CRYPTO_SANITIZE=address,undefined"

docs:
	cmake -B build-docs -DSNICHOLLS_CRYPTO_BUILD_TESTS=OFF -DSNICHOLLS_CRYPTO_BUILD_DOCS=ON
	cmake --build build-docs --target docs

ubuntu:
	scripts/test_ubuntu.sh $(UBUNTU_FLAGS)

oracles:
	scripts/oracles/test.sh

single-include:
	python3 third_party/tooling/scripts/single_include.py

fuzz:
	fuzz/run.sh

compare:
	compare/run.sh

benchmarks:
	cmake -B build-bench -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=$(CXX) -DSNICHOLLS_CRYPTO_BUILD_BENCHMARKS=ON -DSNICHOLLS_CRYPTO_BUILD_TESTS=OFF
	cmake --build build-bench --parallel
	python3 scripts/benchmarks_md.py --build build-bench

demos:
	BUILD=$(BUILD) CONFIG=$(CONFIG) CXX=$(CXX) scripts/run_demos.sh --all

clean:
	rm -rf build build-*
