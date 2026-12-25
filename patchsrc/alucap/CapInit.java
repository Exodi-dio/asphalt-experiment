package dev.alu.cap;

/**
 * Alpha-04 capture build loader.
 * Injected via smali patch into the earliest Application class
 * (com.safedk.android.SafeDKApplication or the game's Application subclass).
 *
 * Responsibilities:
 *  1. System.loadLibrary("alucap") — installs Foxy RPC hooks
 *  2. Expose external dir so the native side can find a writable fallback
 *
 * Everything else about the game is untouched: real connection, real servers,
 * real account. This is pure observation.
 */
public class CapInit {

    private static boolean sLoaded = false;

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

    /** Called from native JNI_OnLoad to locate a writable fallback dir. */
    public static String externalDir() {
        try {
            android.content.Context ctx = android.app.ActivityThread.currentApplication();
            if (ctx != null) {
                java.io.File d = ctx.getExternalFilesDir(null);
                if (d != null) return d.getAbsolutePath();
            }
        } catch (Throwable ignored) { }
        return "/sdcard/Android/data/com.gameloft.android.ANMP.GloftA9HM/files";
    }
}
