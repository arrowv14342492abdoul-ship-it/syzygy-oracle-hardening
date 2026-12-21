# ==============================================================================
# Hardware Pointer Authentication (PAC) Defense Build System
# Multi-Platform Compilation: Darwin arm64e & Enterprise Linux ARM64e
# ==============================================================================

CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -pedantic -std=c11

# Darwin / macOS Apple Silicon Flags (A12-A18, M1-M4)
DARWIN_CC = clang
DARWIN_ARCH = -arch arm64e
DARWIN_FLAGS = -mbranch-protection=standard -DTEST_PAC_RUNNER

# Enterprise Linux ARM64e Flags (ARMv8.5-A / ARMv9 Neoverse, AWS Graviton 3/4)
LINUX_CC = aarch64-linux-gnu-gcc
LINUX_ARCH = -march=armv8.5-a
LINUX_FLAGS = -mbranch-protection=pac-ret+b-key+bti -fstack-protector-strong -DTEST_PAC_RUNNER

.PHONY: all clean test darwin-arm64e linux-arm64 help

all: pac_runner

# Local host target (emulation mode or native compilation)
pac_runner: pac_hardened_callbacks.c pac_hardened_callbacks.h
	$(CC) $(CFLAGS) -DTEST_PAC_RUNNER pac_hardened_callbacks.c -o pac_runner

# Target 1: Apple Silicon Darwin arm64e Binary
darwin-arm64e: pac_hardened_callbacks.c pac_hardened_callbacks.h
	@echo "Building Apple Silicon Darwin arm64e binary with PAC & FPAC..."
	$(DARWIN_CC) $(DARWIN_ARCH) $(DARWIN_FLAGS) $(CFLAGS) pac_hardened_callbacks.c -o pac_runner_darwin
	@echo "Build successful: pac_runner_darwin (verify with 'otool -hv -arch arm64e pac_runner_darwin')"

# Target 2: Enterprise Linux ARM64e Binary
linux-arm64: pac_hardened_callbacks.c pac_hardened_callbacks.h
	@echo "Building Enterprise Linux ARM64e binary with pac-ret+b-key+bti..."
	$(LINUX_CC) $(LINUX_ARCH) $(LINUX_FLAGS) $(CFLAGS) pac_hardened_callbacks.c -o pac_runner_linux
	@echo "Build successful: pac_runner_linux (verify with 'readelf -n pac_runner_linux')"

# Execute local verification test
test: pac_runner
	@echo "Executing Hardware PAC Self-Test Suite..."
	./pac_runner

clean:
	rm -f pac_runner pac_runner_darwin pac_runner_linux *.o

help:
	@echo "Hardware PAC Defense Makefile targets:"
	@echo "  all            - Compile host runner binary"
	@echo "  darwin-arm64e  - Cross-compile/compile for Apple Silicon arm64e"
	@echo "  linux-arm64    - Compile for Enterprise Linux ARM64e (ARMv8.5-A)"
	@echo "  test           - Run local PAC verification suite"
	@echo "  clean          - Remove compiled binaries and objects"
