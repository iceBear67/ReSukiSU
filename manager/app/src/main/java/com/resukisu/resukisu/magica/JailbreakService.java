package com.resukisu.resukisu.magica;

import android.app.Notification;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.system.Os;
import android.util.Log;

import com.resukisu.resukisu.R;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

public class JailbreakService extends Service {
    public static final String EXTRA_MANUAL = "manual";

    private static final String TAG = "JailbreakService";
    private static final int NOTIFICATION_ID = 1;
    private static final int ADB_PORT = 5555;
    private static final String ADB_KEY = "/data/local/tmp/a/adbkey";
    private static final String LOG_NAME = "jailbreak_boot.log";

    private static volatile boolean running = false;
    private PowerManager.WakeLock wakeLock;

    @Override
    public void onCreate() {
        super.onCreate();
        PowerManager pm = getSystemService(PowerManager.class);
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "jailbreak:root");
        wakeLock.acquire(600000);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (running) {
            return START_NOT_STICKY;
        }
        running = true;
        boolean manual = intent != null && intent.getBooleanExtra(EXTRA_MANUAL, false);
        String title = getString(R.string.home_jailbreak);
        Notification notification = JailbreakState.buildNotification(
            this,
            title,
            getString(R.string.jailbreak_running),
            true
        );
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            );
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
        new Thread(() -> runAttempt(manual), "jailbreak").start();
        return START_NOT_STICKY;
    }

    private void runAttempt(boolean manual) {
        File logFile = new File(getCacheDir(), LOG_NAME);
        try {
            if (JailbreakState.isKsuLoaded()) {
                JailbreakState.recordSuccess(this);
                appendLog(logFile, "JAILBREAK_SUCCESS\n");
                showResult(true, "");
                return;
            }

            String bootId = JailbreakState.getBootId();
            if (manual) {
                if (JailbreakState.hasAttemptInCurrentBoot(this, bootId)) {
                    JailbreakState.showNotification(
                        this,
                        2,
                        getString(R.string.jailbreak_failed),
                        getString(R.string.jailbreak_already_attempted),
                        false
                    );
                    return;
                }
                JailbreakState.clearFailure(this);
            }

            JailbreakState.recordAttemptStarted(this, bootId);
            writeLog(logFile, "[service] starting CVE-2026-98260\n");

            if (!"aarch64".equals(Os.uname().machine)) {
                fail(getString(R.string.jailbreak_unsupported_arch), logFile);
                return;
            }

            String prepError = prepareSharedFiles();
            if (prepError != null) {
                fail(prepError, logFile);
                return;
            }

            String nativeLib = new File(
                getApplicationInfo().nativeLibraryDir,
                "libtimer.so"
            ).getAbsolutePath();
            String quotedLib = "'" + nativeLib.replace("'", "'\\''") + "'";
            String command = "mkdir -p /data/local/tmp/a && cp " + quotedLib
                + " /data/local/tmp/a/e && chmod 755 /data/local/tmp/a/e"
                + " && exec /data/local/tmp/a/e fake";

            String logPath = logFile.getAbsolutePath();
            int rc = TimerLauncher.runMiniAdbShell(
                ADB_PORT,
                ADB_KEY,
                command,
                logPath
            );

            boolean rooted = false;
            if (rc == 0) {
                for (int i = 0; i < 5; i++) {
                    if (JailbreakState.isKsuLoaded() ||
                        JailbreakState.hasSuccessResult(bootId)) {
                        rooted = true;
                        break;
                    }
                    Thread.sleep(1000);
                }
            }
            if (rooted) {
                JailbreakState.recordSuccess(this);
                appendLog(logFile, "JAILBREAK_SUCCESS\n");
                showResult(true, "");
            } else {
                String reason = rc == -2
                    ? getString(R.string.jailbreak_native_log_failed)
                    : getString(R.string.jailbreak_failed);
                fail(reason, logFile);
            }
        } catch (Throwable e) {
            Log.e(TAG, "jailbreak failed", e);
            fail("Error: " + e.getMessage(), logFile);
        } finally {
            done();
        }
    }

    private String prepareSharedFiles() {
        File binSrc = new File(getApplicationInfo().nativeLibraryDir, "libtimer.so");
        if (!binSrc.isFile()) {
            return getString(R.string.jailbreak_libtimer_missing);
        }
        File key = new File(ADB_KEY);
        if (!key.isFile() || !key.canRead()) {
            return getString(R.string.jailbreak_setup_required);
        }
        return null;
    }

    private void writeLog(File logFile, String text) {
        try (FileOutputStream out = new FileOutputStream(logFile, false)) {
            out.write(text.getBytes());
        } catch (IOException e) {
            Log.w(TAG, "write log failed", e);
        }
    }

    private void appendLog(File logFile, String text) {
        try (FileOutputStream out = new FileOutputStream(logFile, true)) {
            out.write(text.getBytes());
        } catch (IOException e) {
            Log.w(TAG, "append log failed", e);
        }
    }

    private void fail(String reason, File logFile) {
        JailbreakState.recordFailure(this, reason);
        appendLog(logFile, "[service] " + reason + "\nJAILBREAK_FAILED\n");
        showResult(false, reason);
    }

    private void showResult(boolean success, String reason) {
        String text = success
            ? getString(R.string.jailbreak_success)
            : (reason == null || reason.isEmpty()
                ? getString(R.string.jailbreak_failed)
                : reason);
        JailbreakState.showNotification(
            this,
            2,
            getString(R.string.home_jailbreak),
            text,
            false
        );
    }

    private void done() {
        running = false;
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        if (wakeLock != null && wakeLock.isHeld()) {
            wakeLock.release();
        }
        running = false;
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
