package com.resukisu.resukisu.magica;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.util.Log;

import com.resukisu.resukisu.R;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;

public final class JailbreakState {
    private static final String TAG = "JailbreakState";
    private static final String PREFS = "jailbreak_state";
    private static final String KEY_PENDING_BOOT = "pending_boot_id";
    private static final String KEY_ATTEMPT_TIME = "attempt_time";
    private static final String KEY_FAILURE_REASON = "failure_reason";
    private static final String KEY_LAST_SUCCESS = "last_success_time";
    private static final String RESULT_PATH = "/data/local/tmp/a/timer_result";
    private static final String CHANNEL = "jailbreak";

    public static final int AUTO_ALLOWED = 0;
    public static final int AUTO_BLOCKED = 1;
    public static final int AUTO_ALREADY_ATTEMPTED = 2;

    private JailbreakState() {}

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static String getBootId() {
        File file = new File("/proc/sys/kernel/random/boot_id");
        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            String line = reader.readLine();
            if (line != null && !line.trim().isEmpty()) {
                return line.trim();
            }
        } catch (Exception e) {
            throw new IllegalStateException("Cannot read kernel boot_id", e);
        }
        throw new IllegalStateException("Empty kernel boot_id");
    }

    public static boolean isKsuLoaded() {
        try {
            return com.resukisu.resukisu.Natives.INSTANCE.getVersion() > 0;
        } catch (Throwable e) {
            Log.w(TAG, "failed to query KernelSU version", e);
            return false;
        }
    }

    public static void recordAttemptStarted(Context context, String bootId) {
        prefs(context).edit()
            .putString(KEY_PENDING_BOOT, bootId)
            .putLong(KEY_ATTEMPT_TIME, System.currentTimeMillis())
            .remove(KEY_FAILURE_REASON)
            .commit();
    }

    public static void recordSuccess(Context context) {
        prefs(context).edit()
            .remove(KEY_PENDING_BOOT)
            .remove(KEY_ATTEMPT_TIME)
            .remove(KEY_FAILURE_REASON)
            .putLong(KEY_LAST_SUCCESS, System.currentTimeMillis())
            .commit();
    }

    public static void recordFailure(Context context, String reason) {
        SharedPreferences p = prefs(context);
        SharedPreferences.Editor edit = p.edit()
            .putString(KEY_FAILURE_REASON, reason)
            .putLong(KEY_ATTEMPT_TIME, System.currentTimeMillis());
        if (p.getString(KEY_PENDING_BOOT, "").isEmpty()) {
            edit.putString(KEY_PENDING_BOOT, getBootId());
        }
        edit.commit();
    }

    public static void clearFailure(Context context) {
        prefs(context).edit()
            .remove(KEY_PENDING_BOOT)
            .remove(KEY_ATTEMPT_TIME)
            .remove(KEY_FAILURE_REASON)
            .commit();
    }

    public static boolean hasAttemptInCurrentBoot(Context context, String bootId) {
        return bootId.equals(prefs(context).getString(KEY_PENDING_BOOT, ""));
    }

    public static String getFailureReason(Context context) {
        return prefs(context).getString(KEY_FAILURE_REASON, "");
    }

    public static int checkAutoAllowed(Context context, String bootId) {
        SharedPreferences p = prefs(context);
        String pendingBoot = p.getString(KEY_PENDING_BOOT, "");
        if (pendingBoot.isEmpty()) {
            return AUTO_ALLOWED;
        }
        if (pendingBoot.equals(bootId)) {
            return AUTO_ALREADY_ATTEMPTED;
        }

        Result result = readResult();
        if (result.exists && result.success && pendingBoot.equals(result.bootId)) {
            p.edit()
                .remove(KEY_PENDING_BOOT)
                .remove(KEY_ATTEMPT_TIME)
                .remove(KEY_FAILURE_REASON)
                .commit();
            return AUTO_ALLOWED;
        }

        String reason = p.getString(KEY_FAILURE_REASON, "");
        if (reason.isEmpty()) {
            reason = context.getString(R.string.jailbreak_previous_attempt_incomplete);
        }
        p.edit()
            .putString(KEY_FAILURE_REASON, reason)
            .commit();
        return AUTO_BLOCKED;
    }

    public static boolean hasSuccessResult(String bootId) {
        Result result = readResult();
        return result.exists && result.success && bootId.equals(result.bootId);
    }

    private static Result readResult() {
        File file = new File(RESULT_PATH);
        if (!file.isFile() || !file.canRead()) {
            return new Result(false, false, "");
        }
        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            String line = reader.readLine();
            if (line == null) {
                return new Result(false, false, "");
            }
            String[] parts = line.trim().split("\\s+");
            if (parts.length < 2) {
                return new Result(false, false, "");
            }
            return new Result(true, "success".equals(parts[0]), parts[1]);
        } catch (Exception e) {
            Log.w(TAG, "failed to read jailbreak result", e);
            return new Result(false, false, "");
        }
    }

    public static Notification buildNotification(
        Context context,
        String title,
        String text,
        boolean ongoing
    ) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        NotificationChannel channel = new NotificationChannel(
            CHANNEL,
            context.getString(R.string.jailbreak_notification_channel),
            NotificationManager.IMPORTANCE_HIGH
        );
        manager.createNotificationChannel(channel);

        Intent intent = new Intent(context, com.resukisu.resukisu.ui.MainActivity.class);
        intent.setAction("jailbreak_log");
        intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pendingIntent = PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        return new Notification.Builder(context, CHANNEL)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(pendingIntent)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(ongoing)
            .build();
    }

    public static void showNotification(
        Context context,
        int id,
        String title,
        String text,
        boolean ongoing
    ) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        manager.notify(id, buildNotification(context, title, text, ongoing));
    }

    public static void notifyFailure(Context context, String reason) {
        String text = (reason == null || reason.isEmpty())
            ? context.getString(R.string.jailbreak_failed_skip)
            : context.getString(R.string.jailbreak_failed_skip_reason, reason);
        showNotification(
            context,
            2,
            context.getString(R.string.jailbreak_failed),
            text,
            false
        );
    }

    private static final class Result {
        final boolean exists;
        final boolean success;
        final String bootId;

        Result(boolean exists, boolean success, String bootId) {
            this.exists = exists;
            this.success = success;
            this.bootId = bootId;
        }
    }
}
