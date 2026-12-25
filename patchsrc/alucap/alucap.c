/*
 * libalucap — Foxy RPC capture logger for Asphalt Legends Unite v54.1.0a
 *
 * Alpha-04 capture build. Purely additive: hooks the Foxy dispatcher funnel
 * (read-only observation) and appends JSON-lines to ALU-DATA-MINE/.
 * Does NOT modify game logic, network behavior, or any state the server sees.
 *
 * Build (codespace, NDK r27):
 *   $NDK/build.sh ... or: aarch64-linux-android28-clang -shared -fPIC \
 *       -I<dobby include> alucap.c -o libalucap.so -ldobby -llog -landroid
 *
 * Hook addresses are PLACEHOLDERS — fill from Ghidra re-verification of
 * v54.1.0a libAsphalt9.so (see PATCH_SPEC_capture-v1.md section 2).
 * Offsets are RELATIVE to libAsphalt9.so load base (compute via /proc/self/maps).
 */

#include <jni.h>
#include <android/log.h>
#include <shadowhook.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>

#define LOGT "alucap"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOGT, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOGT, __VA_ARGS__)

/* ---- config ---- */
static char g_dir_primary[600]  = "/sdcard/ALU-DATA-MINE";
static char g_dir_fallback[600] = ""; /* app external files dir (no permission) */
static const char *DIR_PRIMARY  = g_dir_primary;
static const char *DIR_FALLBACK = g_dir_fallback;
static const size_t PAYLOAD_CAP  = 8192;   /* hex-dump cap per payload */
static const size_t UTF8_CAP     = 2048;   /* printable-string extraction cap */

static pthread_mutex_t g_loglock = PTHREAD_MUTEX_INITIALIZER;
static FILE *g_log = NULL;
static FILE *g_bin = NULL;
static char g_session[64];

/* ---- v54.1.0a offsets (PLACEHOLDERS — verify in Ghidra) ---- */
/* Foxy request dispatch funnel (v54.0.5a anchor was 0x0be13ce4; DRIFTS) */
static uintptr_t g_base = 0;                 /* libAsphalt9.so load base */
static off_t     g_off_req  = 0;             /* request funnel file offset */
static off_t     g_off_res  = 0;             /* response funnel file offset */
static off_t     g_off_state = 0;            /* state cache writer offset */

/* ---- helpers ---- */

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + ts.tv_nsec / 1000000ull;
}

static int dir_writable(const char *d) {
    if (!d || !d[0]) return 0;
    mkdir(d, 0777);
    return access(d, W_OK | X_OK) == 0;
}

static const char *pick_dir(void) {
    if (dir_writable(DIR_PRIMARY)) return DIR_PRIMARY;
    if (dir_writable(DIR_FALLBACK)) return DIR_FALLBACK;
    return NULL;
}

/* Escape + hex helpers (no external deps) */
static void append_hex(char *out, size_t outsz, const uint8_t *p, size_t n) {
    static const char H[] = "0123456789abcdef";
    size_t o = 0;
    if (n > PAYLOAD_CAP) n = PAYLOAD_CAP;
    for (size_t i = 0; i < n && o + 2 < outsz; i++) {
        out[o++] = H[p[i] >> 4];
        out[o++] = H[p[i] & 15];
    }
    out[o] = 0;
}

/* Extract printable runs >= 4 chars (anchors type names / IDs in binary payloads) */
static void append_utf8(char *out, size_t outsz, const uint8_t *p, size_t n) {
    size_t o = 0, run = 0;
    if (n > UTF8_CAP) n = UTF8_CAP;
    for (size_t i = 0; i < n && o + 2 < outsz; i++) {
        uint8_t c = p[i];
        if (c >= 0x20 && c < 0x7f) {
            if (run == 0) { if (o + 1 < outsz) out[o++] = ' '; }
            run++;
            if (o + 1 < outsz) out[o++] = (char)c;
        } else {
            if (run >= 4 && o + 1 < outsz) out[o++] = '|';
            run = 0;
        }
    }
    out[o] = 0;
}

static void json_escape(char *out, size_t outsz, const char *s) {
    size_t o = 0;
    for (; *s && o + 7 < outsz; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { out[o++] = '\\'; out[o++] = (char)c; }
        else if (c == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
        else if (c == '\r') { out[o++] = '\\'; out[o++] = 'r'; }
        else if (c < 0x20) { o += (size_t)snprintf(out + o, outsz - o, "\\u%04x", c); }
        else out[o++] = (char)c;
    }
    out[o] = 0;
}

/* ---- the capture entry (called from every hook) ---- */

static void capture(const char *dir, const char *type, const uint8_t *payload,
                    size_t len, int is_response, int ok) {
    if (!g_log) return;
    char hex[PAYLOAD_CAP * 2 + 2];
    char utf[UTF8_CAP * 2 + 4];
    char tesc[256];
    append_hex(hex, sizeof(hex), payload, len);
    append_utf8(utf, sizeof(utf), payload, len);
    json_escape(tesc, sizeof(tesc), type ? type : "?");

    pthread_mutex_lock(&g_loglock);
    fprintf(g_log,
        "{\"ts\":%llu,\"dir\":\"%s\",\"type\":\"%s\",\"len\":%zu,\"ok\":%s,"
        "\"hex\":\"%s\",\"str\":\"%s\"}\n",
        (unsigned long long)now_ms(),
        is_response ? "RES" : "REQ",
        tesc, len, ok ? "true" : "false",
        hex, utf);
    fflush(g_log);
    if (g_bin && payload && len) {
        /* raw binary companion: length-prefixed records for schema recovery */
        uint32_t l32 = (uint32_t)(len > 0xffffffffu ? 0xffffffffu : len);
        fwrite(&l32, 4, 1, g_bin);
        fwrite(payload, 1, len > 0xffffffffu ? 0xfffffffful : len, g_bin);
        fflush(g_bin);
    }
    pthread_mutex_unlock(&g_loglock);
    (void)dir;
}

/* ---- hooks (signatures TBD from Ghidra — param passing adapted per funnel) ---- */

/* Generic trampoline record: logs the call site so we can map the funnel
 * even before we fully understand the struct layout. */
static void hook_req_enter(void *ctx) {
    /* v54.1.0a: signature determined in Ghidra. Typical Foxy pattern:
     * x0 = session/dispatcher obj, x1 = request obj (vtable -> type name),
     * x2 = serialized payload buffer, x3 = payload len.
     * We dump defensively: try type name via vtable string, else hex of buffer. */
    LOGI("REQ funnel hit (ctx=%p)", ctx);
    /* capture(...) filled once offsets confirmed */
}

static void hook_res_enter(void *ctx) {
    LOGI("RES funnel hit (ctx=%p)", ctx);
}

static void hook_state_write(const void *buf, size_t len) {
    /* state cache writer: dump the full blob (this is the golden artifact) */
    LOGI("state cache write: %zu bytes", len);
    capture(NULL, "user_state_cache", (const uint8_t *)buf, len, 1, 1);
}

/* ---- init ---- */

static uintptr_t find_lib_base(const char *name) {
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), m)) {
        if (!strstr(line, name)) continue;
        /* format: start-end perms offset dev inode pathname */
        unsigned long long start = 0, off = 0;
        if (sscanf(line, "%llx-%*llx %*s %llx", &start, &off) == 2) {
            base = (uintptr_t)start - (uintptr_t)off;
            break;
        }
    }
    fclose(m);
    return base;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;

    jclass cls = (*env)->FindClass(env, "dev/alu/cap/CapInit");
    if (!cls) { LOGE("CapInit class missing"); return JNI_ERR; }
    jmethodID mid = (*env)->GetStaticMethodID(env, cls, "externalDir", "()Ljava/lang/String;");
    if (mid) {
        jstring jdir = (jstring)(*env)->CallStaticObjectMethod(env, cls, mid);
        if (jdir) {
            const char *d = (*env)->GetStringUTFChars(env, jdir, NULL);
            if (d) { snprintf(g_dir_primary, sizeof(g_dir_primary), "%s", d);
                     (*env)->ReleaseStringUTFChars(env, jdir, d); }
        }
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    }
    mid = (*env)->GetStaticMethodID(env, cls, "fallbackDir", "()Ljava/lang/String;");
    if (mid) {
        jstring jdir = (jstring)(*env)->CallStaticObjectMethod(env, cls, mid);
        if (jdir) {
            const char *d = (*env)->GetStringUTFChars(env, jdir, NULL);
            if (d) { snprintf(g_dir_fallback, sizeof(g_dir_fallback), "%s", d);
                     (*env)->ReleaseStringUTFChars(env, jdir, d); }
        }
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    }

    const char *dir = pick_dir();
    if (!dir) { LOGE("no writable dir — create /sdcard/ALU-DATA-MINE manually"); return JNI_ERR; }

    snprintf(g_session, sizeof(g_session), "%llu", (unsigned long long)now_ms());
    char path[600];
    snprintf(path, sizeof(path), "%s/foxy_%s.log", dir, g_session);
    g_log = fopen(path, "a");
    snprintf(path, sizeof(path), "%s/foxy_%s.bin", dir, g_session);
    g_bin = fopen(path, "wb");
    snprintf(path, sizeof(path), "%s/capture.log", dir);
    FILE *st = fopen(path, "a");
    if (st) { fprintf(st, "[%llu] alucap started, log=%s\n", (unsigned long long)now_ms(), path); fclose(st); }
    if (!g_log) { LOGE("cannot open log in %s", dir); return JNI_ERR; }

    LOGI("logger ready, dir=%s", dir);

    /* HOOK INSTALLATION — enabled once Ghidra confirms v54.1.0a offsets.
     *
     * g_base = find_lib_base("libAsphalt9.so");
     * if (g_off_req)  DobbyHook((void*)(g_base + g_off_req),  (void*)hook_req_enter, (void**)&g_orig_req);
     * if (g_off_res)  DobbyHook((void*)(g_base + g_off_res),  (void*)hook_res_enter, (void**)&g_orig_res);
     * if (g_off_state) DobbyHook((void*)(g_base + g_off_state), (void*)hook_state_write, (void**)&g_orig_state);
     */
    return JNI_VERSION_1_6;
}
