/*
 * libalucap — Foxy RPC capture logger for Asphalt Legends Unite v54.1.0a
 *
 * Alpha-04 capture build. Purely additive observation: hooks the Foxy
 * request/response funnels and the state-cache path (read-only), appending
 * JSON-lines to /sdcard/ALU-DATA-MINE/. Does NOT modify game logic, network
 * behavior, or any state the server sees.
 *
 * Build (codespace / CI, NDK r27, arm64-v8a):
 *   aarch64-linux-android28-clang -shared -fPIC -O2 \
 *       -I<shadowhook include> alucap.c -o libalucap.so \
 *       -L<shadowhook build> -lshadowhook -llog -landroid
 *
 * ADDRESS MODEL (verified against the v54.1.0a ELF program headers, CI run
 * 51877356163 — do not change without re-verifying):
 *   Ghidra image base = 0x100000, i.e. Ghidra_address = ELF_vaddr + 0x100000.
 *   Segment 1 (.rodata) has p_vaddr=0 / p_offset=0, so ELF vaddr 0 lives at
 *   file offset 0 and is the offset-0 mapping in /proc/self/maps. Its runtime
 *   start is B (= g_base below). Therefore:
 *       runtime_hook_addr = B + (ghidra_addr - 0x100000)
 *
 * HOOK SITES are PLACEHOLDERS (ghidra_off = 0 => skipped). Fill g_hooks[] from
 * the FoxyFunnel54 report (research/foxyfunnel54.txt): request/response funnel
 * + state loader. Each replacement MUST forward to its g_orig_* trampoline with
 * the exact target ABI or the game will crash — so offsets and bodies land
 * together, once the Ghidra decompiles are in hand.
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

/* ---- v54.1.0a address conversion (see header comment) ---- */
#define GHIDRA_IMAGE_BASE 0x100000ull
static uintptr_t g_base = 0;   /* B: runtime address of ELF vaddr 0 */

static uintptr_t ghidra_to_runtime(uintptr_t ghidra_addr) {
    if (!g_base || !ghidra_addr) return 0;
    return g_base + (ghidra_addr - GHIDRA_IMAGE_BASE);
}

/* ---- small helpers ---- */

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

static void capture(const char *type, const uint8_t *payload,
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
}

/* ---- lib base discovery ----
 * B = runtime start of the offset-0 mapping of the library (= runtime address
 * of ELF vaddr 0). Scans /proc/self/maps for the mapping whose file offset is 0.
 */
static uintptr_t find_lib_base(const char *name) {
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), m)) {
        if (!strstr(line, name)) continue;
        /* format: start-end perms offset dev inode pathname */
        unsigned long long start = 0, off = 0;
        if (sscanf(line, "%llx-%*llx %*s %llx", &start, &off) != 2) continue;
        if (off == 0) { base = (uintptr_t)start; break; }
    }
    fclose(m);
    return base;
}

/* ---- hooks (signatures TBD from the FoxyFunnel54 report) ----
 * Each replacement receives the target's real arguments. It MUST log what it
 * needs and then forward to g_orig_* using the exact target ABI. Placeholder
 * bodies below only log; they are inert until g_hooks[] offsets are filled.
 */
static void *g_orig_req   = NULL;
static void *g_orig_res   = NULL;
static void *g_orig_state = NULL;

static void hook_req_enter(void) {
    /* TODO(FoxyFunnel54): request-funnel signature. Log type+payload, then
     * call g_orig_req with the correct ABI. */
    LOGI("REQ funnel hit (placeholder)");
}

static void hook_res_enter(void) {
    /* TODO(FoxyFunnel54): response-funnel signature. */
    LOGI("RES funnel hit (placeholder)");
}

static void hook_state_load(void) {
    /* TODO(FoxyFunnel54): state loader (FUN_0d4e5f14 analog) — dump the
     * decrypted user_state/gamedb blob, then call g_orig_state. */
    LOGI("state load hit (placeholder)");
}

/* ---- hook table ----
 * ghidra_off = Ghidra ram address from the report (e.g. 0x0d4e5f14).
 * 0 => site not resolved yet; install_hooks() skips it. Fill together with the
 * matching hook body above.
 */
typedef struct {
    const char *name;
    uintptr_t   ghidra_off;
    void      (*fn)(void);
    void      **orig;
} cap_hook_t;

static cap_hook_t g_hooks[] = {
    { "foxy_request",  0, hook_req_enter,   &g_orig_req   },
    { "foxy_response", 0, hook_res_enter,   &g_orig_res   },
    { "state_load",    0, hook_state_load,  &g_orig_state },
};

static int install_hooks(void) {
    g_base = find_lib_base("libAsphalt9.so");
    if (!g_base) { LOGE("libAsphalt9.so base not found"); return -1; }
    LOGI("libAsphalt9.so base B=%p (ghidra->runtime: B + addr - 0x100000)", (void *)g_base);

    int installed = 0;
    size_t n = sizeof(g_hooks) / sizeof(g_hooks[0]);
    for (size_t i = 0; i < n; i++) {
        cap_hook_t *h = &g_hooks[i];
        if (!h->ghidra_off) { LOGI("hook %s: ghidra offset not set, skipping", h->name); continue; }
        uintptr_t target = ghidra_to_runtime(h->ghidra_off);
        if (!target) { LOGE("hook %s: runtime addr calc failed", h->name); continue; }
        void *stub = shadowhook_hook_func_addr((void *)target, (void *)h->fn, h->orig);
        if (!stub) {
            int err = shadowhook_get_errno();
            LOGE("hook %s FAILED target=%p errno=%d (%s)", h->name,
                 (void *)target, err, shadowhook_to_errmsg(err));
        } else {
            LOGI("hook %s installed target=%p orig=%p", h->name,
                 (void *)target, h->orig && *h->orig ? *h->orig : NULL);
            installed++;
        }
    }
    return installed;
}

/* ---- JNI entry ---- */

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

    /* Init ShadowHook, then install hooks (no-op until g_hooks[] offsets set). */
    shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);
    int init_errno = shadowhook_get_init_errno();
    if (init_errno != 0) {
        LOGE("shadowhook_init errno=%d (%s)", init_errno, shadowhook_to_errmsg(init_errno));
    }
    install_hooks();

    return JNI_VERSION_1_6;
}
