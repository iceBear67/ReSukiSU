# ReSukiSU + CVE-2026-98260

Fork of [ReSukiSU](https://github.com/ReSukiSU/ReSukiSU) with an integrated CVE-2026-98260 POSIX CPU timer exploit for OnePlus Ace 6T (PLR110) with a locked bootloader. It replaces the previous GhostLock (CVE-2026-43499) integration.

## What's Different

This fork automatically attempts jailbreak on boot on the specific kernel below. The kernel exploit is launched through the existing local ADB channel as the `shell` user (uid 2000), then uses `libksud.so late-load` to load KernelSU.

### Added Components

| File | Description |
|------|-------------|
| `JailbreakService.java` | Foreground service that prepares and launches the exploit |
| `JailbreakState.java` | Persistent failure record, boot reconciliation, and notifications |
| `JailbreakLog.kt` | Real-time exploit log screen |
| `TimerLauncher.java` | Mini-ADB client that runs the exploit as uid 2000 |
| `BootCompletedReceiver.java` | Triggers the exploit when KSU is not loaded, blocked by failure records |
| `HomePage.kt` | Exploit button (visible when KSU is not installed on GKI kernel) |
| `libtimer.so` | Exploit binary for the target kernel, built from `timer/` |
| `libksud.so` | ksud with embedded `kernelsu.ko` modules |
| `timer/` | CVE-2026-98260 source, kernel profiles, and build Makefile |

### Boot Flow

```
BOOT_COMPLETED
  ├─ KSU loaded or su available → clear pending record, skip
  ├─ previous attempt did not succeed → notification only, no auto launch
  └─ otherwise
       → record pending attempt with current boot_id
       → JailbreakService
            → copy libtimer.so and adbkey to /data/local/tmp/a
            → mini-adb connects to 127.0.0.1:5555, authenticates with adbkey
            → adb shell runs /data/local/tmp/a/e fake as uid 2000
            → CVE-2026-98260 fake cred → ksud late-load → KernelSU
            → script writes success to /data/local/tmp/a/timer_result
```

`JailbreakService` runs the exploit as an independent shell process over ADB while the manager process only hosts the mini-ADB client and reads the log. The exploit parks after success and intentionally holds the fake cred page until reboot. Do not kill the parked shell process; reboot is the safe cleanup.

### Bootloop Protection

- Before launching, the service writes a pending attempt record containing the kernel boot ID (`/proc/sys/kernel/random/boot_id`) and commits it synchronously.
- On the next boot, a pending record whose boot ID differs from the current boot is treated as a failure unless `/data/local/tmp/a/timer_result` contains a matching `success <boot_id>` result from the previous boot (which covers the case where `ksud late-load` force-stops the manager before it can clear the record).
- When a failure record is detected, `BootCompletedReceiver` skips automatic launch and posts a notification that opens the log screen.
- Manual retry from the log/exploit button clears the failure record on a new boot. A second attempt in the same boot is refused and asks for a reboot, since a failed attempt can leave a parked process holding a stale timer node.

### One-Time Setup

The exploit must run as `shell` (uid 2000), so the device needs local ADB TCP access and an authorized key:

```bash
adb tcpip 5555
adb shell 'mkdir -p /data/local/tmp/a'
adb push ~/.android/adbkey /data/local/tmp/a/adbkey
adb shell 'chmod 0644 /data/local/tmp/a/adbkey'
```

The service asks the `shell` user over mini-ADB to copy the packaged `libtimer.so` into `/data/local/tmp/a/e` and execute it, so the app process does not need write access to `/data/local/tmp`. The app only reads the authorized key and the exploit result from that directory.

After the first successful run, the exploit script sets `persist.adb.tcp.port=5555` via `resetprop`, so subsequent boots have adbd listening on TCP 5555 automatically. If the first attempt fails, the failure record prevents repeated automatic attempts; restore the one-time setup, reboot, and retry from the manager UI.

## Target Device

| | |
|---|---|
| Device | OnePlus Ace 6T (PLR110) |
| OS | Android 17 |
| Kernel | `6.12.69-android16-6-g5fd39602326e-ab16372235-4k` |
| Bootloader | Locked |

This is a **device-specific build**. The exploit profile matches `g5fd39602326e` at runtime; other kernels are rejected by the exploit.

## Build

Build the exploit binary first:

```bash
cd timer
make ANDROID_HOME=~/Android/
```

Then build the manager APK:

```bash
cd manager
ANDROID_HOME=~/Android/ ./gradlew assembleRelease
```

Requires Android SDK (API 37), NDK 29.0.14206865, and JDK 21.

### Important: ksud is NOT included when building from source

The `libksud.so` binary (which contains embedded `kernelsu.ko` modules) is gitignored upstream and must be added manually before building:

1. Download `ksud-aarch64-linux-android.zip` from [ReSukiSU CI releases](https://github.com/cctv18/ReSukiSU_CI/releases)
2. Extract and place at `manager/app/src/main/jniLibs/arm64-v8a/libksud.so`
3. Then build

Without this step, the APK will not contain ksud and KernelSU cannot be loaded. The exploit will still achieve root, but `su` will not persist.

> The pre-built APK in this fork's releases (if available) already includes both `libksud.so` and `libtimer.so`.

## Exploit Source

See [zjns/CVE-2026-98260](https://github.com/zjns/CVE-2026-98260) for the exploit source and technical details. The mini-ADB launcher is adapted from the previous GhostLock integration.

## Upstream

Based on [ReSukiSU](https://github.com/ReSukiSU/ReSukiSU) — a KernelSU-based root solution for Android.
