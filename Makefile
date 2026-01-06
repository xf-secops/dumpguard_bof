#DumpGuard BOF Makefile, cross-compile for Windows using MinGW

CC = x86_64-w64-mingw32-gcc
LD = x86_64-w64-mingw32-ld

SRC_DIR = src
INC_DIR = include
BUILD_DIR = build

CFLAGS = -c -Os -fno-asynchronous-unwind-tables -fno-ident -fpack-struct=8
CFLAGS += -fno-stack-protector -masm=intel -DBOF
CFLAGS += -Wall -Wno-unused-function
CFLAGS += -I$(INC_DIR) -I$(SRC_DIR)

SRCS = $(SRC_DIR)/dg_buffer.c $(SRC_DIR)/dg_api.c $(SRC_DIR)/dg_asn1_core.c $(SRC_DIR)/dg_tssspasn1.c $(SRC_DIR)/dg_spnegoasn1.c $(SRC_DIR)/dg_krb5asn1.c $(SRC_DIR)/dg_crypto.c $(SRC_DIR)/dg_krb_flow.c $(SRC_DIR)/dg_ntlm_extract.c $(SRC_DIR)/dg_server.c $(SRC_DIR)/dumpguard.c

BOF_OUTPUT = dumpguard.x64.o

.PHONY: all clean

all: $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $(BUILD_DIR)/$(BOF_OUTPUT) $(SRC_DIR)/dumpguard_unified.c
	@echo "[+] Built $(BUILD_DIR)/$(BOF_OUTPUT)"
	@ls -la $(BUILD_DIR)/$(BOF_OUTPUT)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)
	@echo "[+] Cleaned"

symbols: all
	x86_64-w64-mingw32-nm $(BUILD_DIR)/$(BOF_OUTPUT) | head -50
