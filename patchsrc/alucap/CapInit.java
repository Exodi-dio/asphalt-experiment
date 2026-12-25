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
 *  2. Provide the capture directories to the native side
 *
 * Everything else about the game is untouched: real connection, real servers,
 * real account. This is pure observation.
 */
public class CapInit {

    private static boolean sLoaded = false;
    private static volatile Application sApp = null;

    public static void init() {
        if (sLoaded) return;
        sLoaded = true;
        try {
            System.loadLibrary("alucap");
            android.util.Log.i("alucap", "libalucap loaded");
        } catch (Throwable t) {
            android.util.Log.e("alucap", "load failed", t);
        }
    }

    /** Called by CapInitFactory right after the Application is instantiated. */
    public static void setApplication(Application app) {
        sApp = app;
    }

    /** Primary capture dir (user-created, reachable via MANAGE_EXTERNAL_STORAGE). */
    public static String externalDir() {
        try {
            return Environment.getExternalStorageDirectory().getAbsolutePath() + "/ALU-DATA-MINE";
        } catch (Throwable t) {
            return "/storage/emulated/0/ALU-DATA-MINE";
        }
    }

    /** Fallback dir: app-specific external files dir (no permissions needed). */
    public static String fallbackDir() {
        try {
            Application app = sApp;
            if (app != null) {
                java.io.File d = app.getExternalFilesDir(null);
                if (d != null) return d.getAbsolutePath();
            }
        } catch (Throwable ignored) { }
        return "/storage/emulated/0/Android/data/com.gameloft.android.ANMP.GloftA9HM/files";
    }
}
