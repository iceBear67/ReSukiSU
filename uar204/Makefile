API ?= 29
ANDROID_HOME ?= $(HOME)/Android
NDK_ROOT ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_HOME)/ndk/29.0.14206865)
CC := $(NDK_ROOT)/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android$(API)-clang
OUT_DIR := ../manager/app/src/main/jniLibs/arm64-v8a
EXPLOIT_OUT := $(OUT_DIR)/libuar204.so
PAYLOAD_OUT := $(OUT_DIR)/libuar_root_payload.so

CFLAGS := -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I.
LDFLAGS := -pthread

.PHONY: all clean

all: $(EXPLOIT_OUT) $(PAYLOAD_OUT)

$(EXPLOIT_OUT): uar204_write.c uar204_target.h
	$(CC) $(CFLAGS) uar204_write.c -o $(EXPLOIT_OUT) $(LDFLAGS)

$(PAYLOAD_OUT): uar_root_payload.c
	$(CC) $(CFLAGS) uar_root_payload.c -o $(PAYLOAD_OUT) $(LDFLAGS)

clean:
	rm -f $(EXPLOIT_OUT) $(PAYLOAD_OUT)
