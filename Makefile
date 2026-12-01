# Author: Dravin (@kernal-ptrace-sha512-entropy)
# Target: x86_64 Hardware AES-NI & PCLMULQDQ Engine

CC      := gcc
CFLAGS  := -O3 -Wall -Wextra -std=c11 -maes -mpclmul -D_DEFAULT_SOURCE
TARGET  := aesni_gcm
SRC     := aesni_gcm.c

.PHONY: all clean check-cpu

all: check-cpu $(TARGET)

check-cpu:
	@grep -q "aes" /proc/cpuinfo || (echo "[!] Error: CPU lacks AES-NI instructions"; exit 1)
	@grep -q "pclmulqdq" /proc/cpuinfo || (echo "[!] Error: CPU lacks PCLMULQDQ instructions"; exit 1)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)
	@echo "[+] Built hardware-accelerated binary: ./$(TARGET)"

clean:
	rm -f $(TARGET)
