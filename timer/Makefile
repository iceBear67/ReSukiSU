API ?= 35
ANDROID_HOME ?= $(HOME)/Android
NDK_ROOT ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_HOME)/ndk/29.0.14206865)
CC := $(NDK_ROOT)/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android$(API)-clang
OUT := ../manager/app/src/main/jniLibs/arm64-v8a/libtimer.so

CFLAGS := -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I. \
	-ffunction-sections -fdata-sections
LDFLAGS := -Wl,--gc-sections -Wl,-s -Wl,--build-id=none \
	-Wl,-z,norelro -pthread

.PHONY: all clean

all: $(OUT)

$(OUT): timer.c profiles.h
	$(CC) $(CFLAGS) timer.c -o $(OUT) $(LDFLAGS)

clean:
	rm -f $(OUT)
