package com.resukisu.resukisu.magica;

import static com.resukisu.resukisu.magica.AppZygotePreload.TAG;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

public class BootCompletedReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) {
            return;
        }
        var action = intent.getAction();
        // Skip LOCKED_BOOT_COMPLETED — credential-encrypted storage not available yet,
        // KernelSUApplication will crash. Only handle BOOT_COMPLETED (after unlock).
        if (Intent.ACTION_LOCKED_BOOT_COMPLETED.equals(action)) {
            return;
        }
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !"com.resukisu.resukisu.magica.LAUNCH".equals(action)) {
            return;
        }
        try {
            boolean ksuLoaded = JailbreakState.isKsuLoaded();

            boolean suAvailable = false;
            if (!ksuLoaded) {
                // Check if su is already available (e.g., after soft reboot)
                try {
                    Process proc = Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
                    java.io.BufferedReader suReader = new java.io.BufferedReader(
                        new java.io.InputStreamReader(proc.getInputStream()));
                    String output = suReader.readLine();
                    suReader.close();
                    if (!proc.waitFor(5, java.util.concurrent.TimeUnit.SECONDS)) {
                        proc.destroyForcibly();
                    }
                    if (output != null && output.contains("uid=0")) {
                        suAvailable = true;
                    }
                } catch (Exception ignored) {}
            }

            if (ksuLoaded || suAvailable) {
                JailbreakState.recordSuccess(context);
                Log.i(TAG, "Skipping JailbreakService (KSU or su already available)");
            } else {
                String bootId = JailbreakState.getBootId();
                int decision = JailbreakState.checkAutoAllowed(context, bootId);
                if (decision == JailbreakState.AUTO_ALLOWED) {
                    JailbreakState.recordAttemptStarted(context, bootId);
                    try {
                        context.startForegroundService(new Intent(context, JailbreakService.class));
                        Log.i(TAG, "JailbreakService started (KSU not loaded, su not available)");
                    } catch (Throwable e) {
                        String reason = "startForegroundService: " + e.getClass().getSimpleName();
                        JailbreakState.recordFailure(context, reason);
                        JailbreakState.notifyFailure(context, reason);
                        Log.e(TAG, "Failed to start JailbreakService", e);
                    }
                } else if (decision == JailbreakState.AUTO_BLOCKED) {
                    String reason = JailbreakState.getFailureReason(context);
                    JailbreakState.notifyFailure(context, reason);
                    Log.w(TAG, "Skipping automatic jailbreak due to failure record: " + reason);
                } else {
                    Log.i(TAG, "Skipping automatic jailbreak: already attempted this boot");
                }
            }

            context.startService(new Intent(context, MagicaService.class));
            Log.i(TAG, "MagicaService started from boot action: " + action);
        } catch (Throwable e) {
            Log.e(TAG, "Failed to start service from boot action: " + action, e);
        }
    }
}
