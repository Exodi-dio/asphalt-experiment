package dev.alu.cap;

import android.app.Application;
import android.os.Environment;

/**
 * Alpha-04 capture build loader.
 * Loaded from {@code CapInitFactory.instantiateApplication} through the manifest's
 * {@code android:appComponentFactory} attribute.
 *
 * Responsibilities:
 *  1. System.loadLibrary("alucap") — installs Foxy RPC hooks
 *  2. Resolve + create the capture directories and hand them to the native side
 *  3. Write a tiny startup marker into the fallback dir so capture-layer startup
 *     is always observable even if the native library fails to load
 *
 * Everything else about the game is untouched: real connection, real servers,
 * real account. This is pure observation.
 */
public class CapInit {

    private static boolean sLoaded = false;
    private static volatile String sLoadStatus = "not attempted";
    private static volatile Application sApp = null;

    /** Implemented in libalucap.so: receives full capture directory paths. */
    public static native void nativeSetDirs(String primary, String fallback);

    public static void init() {
        if (sLoaded) return;
        sLoaded = true;
        try {
            System.loadLibrary("alucap");
            sLoadStatus = "ok";
            android.util.Log.i("alucap", "libalucap loaded");
        } catch (Throwable t) {
            sLoadStatus = "fail: " + t;
            android.util.Log.e("alucap", "load failed", t);
        }
    }

    /** Called by CapInitFactory right after the Application is instantiated. */
    public static void setApplication(Application app) {
        sApp = app;
        String primary = externalDir();
        String fallback = fallbackDir();
        try {
            java.io.File fb = new java.io.File(fallback);
            fb.mkdirs();
            writeMarker(fb, primary, fallback);
        } catch (Throwable t) {
            android.util.Log.e("alucap", "fallback marker failed", t);
        }
        try {
            nativeSetDirs(primary, fallback);
        } catch (Throwable t) {
            android.util.Log.e("alucap", "nativeSetDirs failed", t);
        }
    }

    /** Primary capture dir (user-created, reachable via MANAGE_EXTERNAL_STORAGE). */
    public static String externalDir() {
        try {
            return Environment.getExternalStorageDirectory().getAbsolutePath() + "/ALU-DATA-MINE";
        } catch (Throwable t) {
            return "/storage/emulated/0/ALU-DATA-MINE";
        }
    }

    /**
     * Fallback capture dir: app-specific external files dir (no permissions needed).
     * getExternalFilesDir() creates the parent files/ directory for us.
     */
    public static String fallbackDir() {
        try {
            Application app = sApp;
            if (app != null) {
                java.io.File d = app.getExternalFilesDir(null);
                if (d != null) return d.getAbsolutePath() + "/ALU-DATA-MINE";
            }
        } catch (Throwable ignored) { }
        return "/storage/emulated/0/Android/data/com.gameloft.android.ANMP.GloftA9HM/files/ALU-DATA-MINE";
    }

    private static void writeMarker(java.io.File dir, String primary, String fallback) {
        if (dir == null || !dir.isDirectory()) return;
        java.io.File m = new java.io.File(dir, "startup-java.txt");
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(m, false)) {
            String s = "time_ms=" + System.currentTimeMillis()
                    + "\nloaded=" + sLoadStatus
                    + "\nprimary=" + primary
                    + "\nfallback=" + fallback + "\n";
            out.write(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (Throwable ignored) { }
    }
}
