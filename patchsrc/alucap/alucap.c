/*
 * libalucap — Foxy RPC capture logger for Asphalt Legends Unite v54.1.0a
 *
 * Alpha-04b observation-only build (directory + diagnostics hardening):
 *   - creates output directories immediately at library load (not waiting for
 *     libAsphalt9.so), using recursive mkdir (parents created as needed)
 *   - takes primary/fallback output dirs from Java (CapInit already creates the
 *     app external files dir via getExternalFilesDir, so the fallback parent
 *     always exists)
 *   - logs heartbeat/status events (wait_lib, lib_base, shadowhook_init,
 *     hook_install, hooks_done) so failures are always visible in the JSONL
 *
 * Hooks Foxy/JWeb request + response funnels and the offline state loader,
 * writes JSON-lines + raw payload files to /sdcard/ALU-DATA-MINE (app external
 * files dir fallback), and snapshots the app-private state files. Does NOT
 * modify game logic, network behavior, or any state the server sees.
 *
 * ADDRESS MODEL (verified against v54.1.0a ELF program headers):
 *   Ghidra_address = ELF_vaddr + 0x100000.
 *   offset-0 mapping start B = runtime address of ELF vaddr 0.
 *   runtime_addr = B + (Ghidra_address - 0x100000) = B + ELF_vaddr.
 *
 * HOOK SITES (ELF vaddr == Ghidra - 0x100000):
 *   request logger   ELF 0x0bcc3308 (Ghidra 0x0bdc3308)  x0 = Request*
 *   response logger  ELF 0x0bcc67e8 (Ghidra 0x0bdc67e8)  x0 = JWebResult*,
 *                                                        x1 = Request* (logger)
 *   JWebResultAdapter ELF 0x0bd1efa0 (Ghidra 0x0be1efa0) x8 = sret, x0 = service,
 *                                                        x1 = JWebResult*
 *   state loader     ELF 0x0d3e5f14 (Ghidra 0x0d4e5f14)  x0 = manager, x1..x4
 */

#define _GNU_SOURCE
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
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>

#define LOGT "alucap"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOGT, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOGT, __VA_ARGS__)

/* ---- configuration ---- */
#define OUT_PRIMARY  "/sdcard/ALU-DATA-MINE"
#define OUT_FALLBACK "/storage/emulated/0/Android/data/com.gameloft.android.ANMP.GloftA9HM/files/ALU-DATA-MINE"
#define DEFAULT_PKG  "com.gameloft.android.ANMP.GloftA9HM"
#define GHIDRA_IMAGE_BASE 0x100000ull
#define MAX_BLOB        (16u * 1024u * 1024u)   /* max raw payload captured */
#define PREVIEW_BYTES   600u
#define INLINE_STR_CAP  1024u
#define SNAP_MAX_FILE   (16u * 1024u * 1024u)
#define SNAP_MAX_PASS   (128u * 1024u * 1024u)

/* ---- runtime state ---- */
static char g_primary[640] = OUT_PRIMARY;
static char g_fallback[640] = OUT_FALLBACK;
static char g_out[640] = "";
static int g_logfd = -1;
static uint32_t g_session = 0;
static uint32_t g_seq = 0;
static uintptr_t g_base = 0;
static volatile int g_ready = 0;
static volatile int g_out_ok = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int t_in_hook = 0;

/* ---- time / io helpers ---- */
static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000);
}

static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

/* ---- string builder ---- */
typedef struct { char *p; size_t n, cap; } sb_t;

static int sb_init(sb_t *b, size_t cap) {
    b->p = (char *)malloc(cap);
    if (!b->p) { b->n = b->cap = 0; return 0; }
    b->cap = cap;
    b->n = 0;
    b->p[0] = 0;
    return 1;
}

static void sb_free(sb_t *b) {
    free(b->p);
    b->p = NULL;
    b->n = b->cap = 0;
}

static void sb_appendn(sb_t *b, const char *s, size_t n) {
    if (!b->p || n == 0) return;
    if (b->n + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 1024;
        while (nc < b->n + n + 1) nc *= 2;
        char *np = (char *)realloc(b->p, nc);
        if (!np) { b->p[b->n] = 0; return; }
        b->p = np;
        b->cap = nc;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}

static void sb_appends(sb_t *b, const char *s) {
    if (s) sb_appendn(b, s, strlen(s));
}

static void sb_appendf(sb_t *b, const char *fmt, ...) {
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n < sizeof(tmp)) {
        sb_appendn(b, tmp, (size_t)n);
        return;
    }
    char *big = (char *)malloc((size_t)n + 1);
    if (!big) return;
    va_start(ap, fmt);
    vsnprintf(big, (size_t)n + 1, fmt, ap);
    va_end(ap);
    sb_appendn(b, big, (size_t)n);
    free(big);
}

/* JSON string from raw bytes (ASCII-safe, always valid JSON) */
static void sb_append_json_str(sb_t *b, const uint8_t *src, size_t len, size_t cap) {
    sb_appends(b, "\"");
    if (len > cap) len = cap;
    char c1[2];
    for (size_t i = 0; i < len; i++) {
        uint8_t c = src ? src[i] : 0;
        if (c == '"' || c == '\\') {
            c1[0] = '\\'; c1[1] = (char)c;
            sb_appendn(b, c1, 2);
        } else if (c == '\n') {
            sb_appends(b, "\\n");
        } else if (c == '\r') {
            sb_appends(b, "\\r");
        } else if (c == '\t') {
            sb_appends(b, "\\t");
        } else if (c < 0x20 || c >= 0x7f) {
            sb_appendf(b, "\\u%04x", (unsigned)c);
        } else {
            c1[0] = (char)c;
            sb_appendn(b, c1, 1);
        }
    }
    sb_appends(b, "\"");
}

static void emit_line_locked(sb_t *b) {
    if (g_logfd >= 0 && b->p && b->n) {
        sb_appends(b, "\n");
        write_all_fd(g_logfd, b->p, b->n);
    }
    sb_free(b);
}

/* ---- readable-memory map cache (garbage-pointer guard) ---- */
typedef struct { uintptr_t start, end; } map_range_t;
static map_range_t g_maps[2048];
static int g_maps_n = 0;
static uint64_t g_maps_ts = 0;
static pthread_mutex_t g_maps_lock = PTHREAD_MUTEX_INITIALIZER;

/* caller holds g_maps_lock */
static void refresh_maps_locked(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    char line[512];
    int n = 0;
    const int maxn = (int)(sizeof(g_maps) / sizeof(g_maps[0]));
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        if (n < maxn) {
            g_maps[n].start = (uintptr_t)s;
            g_maps[n].end = (uintptr_t)e;
            n++;
        }
    }
    fclose(f);
    g_maps_n = n;
    g_maps_ts = now_ms();
}

static int mem_ok(const void *p, size_t n) {
    if (!p) return 0;
    uintptr_t a = (uintptr_t)p;
    if (n > (uintptr_t)-1 - a) return 0;
    uintptr_t b = a + n;
    pthread_mutex_lock(&g_maps_lock);
    uint64_t now = now_ms();
    if (g_maps_n == 0 || now - g_maps_ts > 30000) refresh_maps_locked();
    int ok = 0;
    for (int i = 0; i < g_maps_n; i++) {
        if (a >= g_maps[i].start && b <= g_maps[i].end) { ok = 1; break; }
    }
    if (!ok) {
        refresh_maps_locked();
        for (int i = 0; i < g_maps_n; i++) {
            if (a >= g_maps[i].start && b <= g_maps[i].end) { ok = 1; break; }
        }
    }
    pthread_mutex_unlock(&g_maps_lock);
    return ok;
}

static uint32_t rd32(const void *obj, size_t off) {
    uint32_t v = 0;
    memcpy(&v, (const uint8_t *)obj + off, 4);
    return v;
}

static uint8_t rd8(const void *obj, size_t off) {
    return ((const uint8_t *)obj)[off];
}

/* ---- Foxy custom 16-byte string reader ---- */
typedef struct {
    const uint8_t *ptr;
    uint32_t len;
    int ok;   /* ptr/len verified readable and within MAX_BLOB */
} cstr_t;

static cstr_t get_custom_str(const void *obj, size_t ptr_off) {
    cstr_t r;
    memset(&r, 0, sizeof(r));
    if (!obj || !mem_ok(obj, ptr_off + 16)) return r;
    uint64_t p = 0;
    uint32_t l = 0;
    memcpy(&p, (const uint8_t *)obj + ptr_off, 8);
    memcpy(&l, (const uint8_t *)obj + ptr_off + 12, 4);
    r.len = l;
    if (!p || l == 0) return r;
    if (l > MAX_BLOB) return r;
    if (!mem_ok((const void *)(uintptr_t)p, (size_t)l)) return r;
    r.ptr = (const uint8_t *)(uintptr_t)p;
    r.ok = 1;
    return r;
}

/* ---- libc++ std::string reader (raw copy) ---- */
static int read_libcxx_str(const void *obj, size_t off, char *out, size_t outsz, size_t *outlen) {
    *outlen = 0;
    if (outsz) out[0] = 0;
    if (!obj || !mem_ok(obj, off + 24)) return 0;
    const uint8_t *b = (const uint8_t *)obj + off;
    const uint8_t *p = NULL;
    size_t len = 0;
    if ((b[0] & 1) == 0) {
        len = (size_t)(b[0] >> 1);
        if (len > 22) len = 22;
        p = b + 1;
    } else {
        uint64_t sz = 0, pp = 0;
        memcpy(&sz, b + 8, 8);
        memcpy(&pp, b + 16, 8);
        if (sz > 4096 || !pp) return 0;
        if (sz && !mem_ok((const void *)(uintptr_t)pp, (size_t)sz)) return 0;
        len = (size_t)sz;
        p = (const uint8_t *)(uintptr_t)pp;
    }
    if (len >= outsz) len = outsz - 1;
    if (len) memcpy(out, p, len);
    out[len] = 0;
    *outlen = len;
    return 1;
}

/* ---- package name from /proc/self/cmdline ---- */
static void get_pkg_name(char *out, size_t outsz) {
    out[0] = 0;
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = 0;
    size_t i = 0;
    while (i < (size_t)n && buf[i] && buf[i] != ':') i++;
    if (i == 0 || i >= outsz) return;
    memcpy(out, buf, i);
    out[i] = 0;
}

/* ---- output dir / raw files ---- */
static int mkdir_p(const char *path) {
    char tmp[760];
    size_t len = path ? strlen(path) : 0;
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    if (len > 1 && tmp[len - 1] == '/') tmp[len - 1] = 0;
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            if (mkdir(tmp, 0777) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0777) != 0 && errno != EEXIST) return -1;
    struct stat st;
    if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
    return 0;
}

static int test_writable(const char *dir) {
    if (!dir || !dir[0]) return 0;
    if (mkdir_p(dir) != 0) return 0;
    char p[760];
    snprintf(p, sizeof(p), "%s/.alu_write_test", dir);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (fd < 0) return 0;
    int rc = write_all_fd(fd, "ok", 2);
    close(fd);
    unlink(p);
    return rc == 0;
}

/* caller holds g_lock. Opens the log in the first writable candidate dir. */
static int init_output_locked(void) {
    if (g_logfd >= 0) return 0;
    const char *cands[4];
    int nc = 0;
    cands[nc++] = g_primary;
    cands[nc++] = g_fallback;
    if (strcmp(g_primary, OUT_PRIMARY) != 0) cands[nc++] = OUT_PRIMARY;
    if (strcmp(g_fallback, OUT_FALLBACK) != 0) cands[nc++] = OUT_FALLBACK;

    char attempts[512];
    attempts[0] = 0;
    for (int i = 0; i < nc; i++) {
        const char *dir = cands[i];
        if (!dir || !dir[0]) continue;
        if (!test_writable(dir)) {
            int e = errno;
            char tmp[200];
            snprintf(tmp, sizeof(tmp), "%s:e%d;", dir, e);
            strncat(attempts, tmp, sizeof(attempts) - strlen(attempts) - 1);
            continue;
        }
        char p[800];
        snprintf(g_out, sizeof(g_out), "%s", dir);
        snprintf(p, sizeof(p), "%s/raw", g_out);
        mkdir_p(p);
        snprintf(p, sizeof(p), "%s/private", g_out);
        mkdir_p(p);
        snprintf(p, sizeof(p), "%s/foxy_capture.jsonl", g_out);
        int fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
        if (fd < 0) {
            int e = errno;
            char tmp[200];
            snprintf(tmp, sizeof(tmp), "%s:logopen-e%d;", dir, e);
            strncat(attempts, tmp, sizeof(attempts) - strlen(attempts) - 1);
            g_out[0] = 0;
            continue;
        }
        g_logfd = fd;
        if (!g_session) g_session = (uint32_t)(now_ms() & 0xffffffffu);
        g_out_ok = 1;
        char pkg[128];
        get_pkg_name(pkg, sizeof(pkg));
        if (!pkg[0]) snprintf(pkg, sizeof(pkg), "%s", DEFAULT_PKG);
        sb_t b;
        if (sb_init(&b, 1024)) {
            sb_appendf(&b,
                "{\"ts\":%llu,\"kind\":\"session_start\",\"session\":%u,\"pid\":%d,"
                "\"pkg\":\"%s\",\"out\":\"%s\",\"attempts\":",
                (unsigned long long)now_ms(), (unsigned)g_session, (int)getpid(),
                pkg, g_out);
            sb_append_json_str(&b, (const uint8_t *)attempts, strlen(attempts), 512);
            sb_appends(&b, "}");
            emit_line_locked(&b);
        }
        LOGI("capture dir=%s fd=%d", g_out, g_logfd);
        return 0;
    }
    LOGE("no writable output dir; attempts=%s", attempts);
    return -1;
}

static int save_raw(const char *kind, uint32_t seq, const uint8_t *p, size_t len,
                    char *rel, size_t relsz) {
    if (!g_out[0] || !p || len == 0 || len > MAX_BLOB) return 0;
    char name[128];
    snprintf(name, sizeof(name), "%s-%08x-%06u.bin", kind, g_session, (unsigned)seq);
    char full[800];
    snprintf(full, sizeof(full), "%s/raw/%s", g_out, name);
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (fd < 0) return 0;
    int rc = write_all_fd(fd, p, len);
    close(fd);
    if (rc != 0) return 0;
    snprintf(rel, relsz, "raw/%s", name);
    return 1;
}

/* ---- capture observers (called from the naked trampolines) ---- */

__attribute__((visibility("hidden"), used, noinline))
void obs_req_hook(void *req) {
    if (!g_ready || t_in_hook || !req) return;
    t_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    uint32_t seq = ++g_seq;
    uint64_t ts = now_ms();

    uint32_t en = 0;
    if (mem_ok(req, 0x30)) en = rd32(req, 0x28);
    cstr_t payload = get_custom_str(req, 0x200);
    cstr_t s458 = get_custom_str(req, 0x458);

    char idtmp[512];
    size_t idlen = 0;
    int idok = read_libcxx_str(req, 0x20, idtmp, sizeof(idtmp), &idlen);

    char rel[128] = "";
    int hasfile = 0;
    if (payload.ok && payload.len)
        hasfile = save_raw("req", seq, payload.ptr, payload.len, rel, sizeof(rel));

    sb_t b;
    if (sb_init(&b, 4096)) {
        sb_appendf(&b,
            "{\"ts\":%llu,\"kind\":\"req\",\"seq\":%u,\"enum\":%u,\"len\":%u,\"len_ok\":%s",
            (unsigned long long)ts, (unsigned)seq, (unsigned)en,
            (unsigned)payload.len, payload.ok ? "true" : "false");
        sb_appendf(&b, ",\"id_ok\":%s,\"id\":", idok ? "true" : "false");
        sb_append_json_str(&b, (const uint8_t *)idtmp, idok ? idlen : 0, 512);
        sb_appendf(&b, ",\"url_len\":%u,\"url\":", (unsigned)s458.len);
        sb_append_json_str(&b, s458.ok ? s458.ptr : NULL, s458.ok ? s458.len : 0, INLINE_STR_CAP);
        if (hasfile) sb_appendf(&b, ",\"file\":\"%s\"", rel);
        sb_appends(&b, ",\"preview\":");
        sb_append_json_str(&b, payload.ok ? payload.ptr : NULL, payload.ok ? payload.len : 0, PREVIEW_BYTES);
        sb_appends(&b, "}");
        emit_line_locked(&b);
    }
    pthread_mutex_unlock(&g_lock);
    t_in_hook = 0;
}

static void capture_response(const void *resp, const char *kind) {
    if (!g_ready || t_in_hook || !resp) return;
    t_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    uint32_t seq = ++g_seq;
    uint64_t ts = now_ms();

    uint32_t code = 0;
    uint8_t flag28 = 0;
    if (mem_ok(resp, 0x30)) {
        code = rd32(resp, 0x20);
        flag28 = rd8(resp, 0x28);
    }
    cstr_t body = get_custom_str(resp, 0x90);
    cstr_t s48 = get_custom_str(resp, 0x48);
    cstr_t s58 = get_custom_str(resp, 0x58);
    cstr_t sa0 = get_custom_str(resp, 0xa0);

    char rel[128] = "";
    int hasfile = 0;
    if (body.ok && body.len)
        hasfile = save_raw(kind, seq, body.ptr, body.len, rel, sizeof(rel));

    sb_t b;
    if (sb_init(&b, 4096)) {
        sb_appendf(&b,
            "{\"ts\":%llu,\"kind\":\"%s\",\"seq\":%u,\"code\":%u,\"flag\":%u,"
            "\"len\":%u,\"len_ok\":%s,\"len48\":%u,\"len58\":%u,\"lena0\":%u",
            (unsigned long long)ts, kind, (unsigned)seq, (unsigned)code,
            (unsigned)flag28, (unsigned)body.len, body.ok ? "true" : "false",
            (unsigned)s48.len, (unsigned)s58.len, (unsigned)sa0.len);
        sb_appends(&b, ",\"url\":");
        sb_append_json_str(&b, s48.ok ? s48.ptr : NULL, s48.ok ? s48.len : 0, INLINE_STR_CAP);
        sb_appends(&b, ",\"err\":");
        sb_append_json_str(&b, s58.ok ? s58.ptr : NULL, s58.ok ? s58.len : 0, INLINE_STR_CAP);
        sb_appends(&b, ",\"s2\":");
        sb_append_json_str(&b, sa0.ok ? sa0.ptr : NULL, sa0.ok ? sa0.len : 0, INLINE_STR_CAP);
        if (hasfile) sb_appendf(&b, ",\"file\":\"%s\"", rel);
        sb_appends(&b, ",\"preview\":");
        sb_append_json_str(&b, body.ok ? body.ptr : NULL, body.ok ? body.len : 0, PREVIEW_BYTES);
        sb_appends(&b, "}");
        emit_line_locked(&b);
    }
    pthread_mutex_unlock(&g_lock);
    t_in_hook = 0;
}

__attribute__((visibility("hidden"), used, noinline))
void obs_resp_hook(void *resp) {
    capture_response(resp, "resp");
}

__attribute__((visibility("hidden"), used, noinline))
void obs_adapter_hook(void *svc, void *jweb_result) {
    (void)svc;
    capture_response(jweb_result, "respadp");
}

__attribute__((visibility("hidden"), used, noinline))
void obs_state_hook(void *a0, void *a1, void *a2, void *a3, void *a4) {
    if (!g_ready || t_in_hook) return;
    t_in_hook = 1;
    pthread_mutex_lock(&g_lock);
    uint32_t seq = ++g_seq;
    uint64_t ts = now_ms();
    sb_t b;
    if (sb_init(&b, 512)) {
        sb_appendf(&b,
            "{\"ts\":%llu,\"kind\":\"state_load\",\"seq\":%u,"
            "\"a0\":\"0x%llx\",\"a1\":\"0x%llx\",\"a2\":\"0x%llx\","
            "\"a3\":\"0x%llx\",\"a4\":\"0x%llx\"}",
            (unsigned long long)ts, (unsigned)seq,
            (unsigned long long)(uintptr_t)a0, (unsigned long long)(uintptr_t)a1,
            (unsigned long long)(uintptr_t)a2, (unsigned long long)(uintptr_t)a3,
            (unsigned long long)(uintptr_t)a4);
        emit_line_locked(&b);
    }
    pthread_mutex_unlock(&g_lock);
    t_in_hook = 0;
}

/* ---- ShadowHook orig pointers + naked trampolines ---- */
__attribute__((visibility("hidden"))) void *g_orig_req = NULL;
__attribute__((visibility("hidden"))) void *g_orig_resp = NULL;
__attribute__((visibility("hidden"))) void *g_orig_adapter = NULL;
__attribute__((visibility("hidden"))) void *g_orig_state = NULL;

#define SAVE_RESTORE_AND_CALL(obs, origsym) \
    "bti c\n" \
    "stp x0, x1, [sp, #-96]!\n" \
    "stp x2, x3, [sp, #16]\n" \
    "stp x4, x5, [sp, #32]\n" \
    "stp x6, x7, [sp, #48]\n" \
    "stp x8, x30, [sp, #64]\n" \
    "stp x9, x10, [sp, #80]\n" \
    "bl " obs "\n" \
    "ldp x9, x10, [sp, #80]\n" \
    "ldp x8, x30, [sp, #64]\n" \
    "ldp x6, x7, [sp, #48]\n" \
    "ldp x4, x5, [sp, #32]\n" \
    "ldp x2, x3, [sp, #16]\n" \
    "ldp x0, x1, [sp], #96\n" \
    "adrp x16, " origsym "\n" \
    "ldr x16, [x16, :lo12:" origsym "]\n" \
    "br x16\n"

__attribute__((naked, visibility("hidden"), used))
void hook_req_entry(void) {
    __asm__ volatile(SAVE_RESTORE_AND_CALL("obs_req_hook", "g_orig_req"));
}

__attribute__((naked, visibility("hidden"), used))
void hook_resp_entry(void) {
    __asm__ volatile(SAVE_RESTORE_AND_CALL("obs_resp_hook", "g_orig_resp"));
}

__attribute__((naked, visibility("hidden"), used))
void hook_adapter_entry(void) {
    __asm__ volatile(SAVE_RESTORE_AND_CALL("obs_adapter_hook", "g_orig_adapter"));
}

__attribute__((naked, visibility("hidden"), used))
void hook_state_entry(void) {
    __asm__ volatile(SAVE_RESTORE_AND_CALL("obs_state_hook", "g_orig_state"));
}

/* ---- lib base discovery ---- */
static uintptr_t find_lib_base(const char *name) {
    FILE *m = fopen("/proc/self/maps", "r");
    if (!m) return 0;
    char line[512];
    uintptr_t base = 0;
    while (fgets(line, sizeof(line), m)) {
        if (!strstr(line, name)) continue;
        unsigned long long start = 0, off = 0;
        if (sscanf(line, "%llx-%*llx %*s %llx", &start, &off) != 2) continue;
        if (off == 0) { base = (uintptr_t)start; break; }
    }
    fclose(m);
    return base;
}

static uintptr_t ghidra_to_runtime(uintptr_t ghidra_addr) {
    if (!g_base || !ghidra_addr) return 0;
    return g_base + (ghidra_addr - GHIDRA_IMAGE_BASE);
}

/* ---- status events ---- */
static void emit_status(const char *kind, const char *name, int ok, uintptr_t val,
                        int num, const char *msg) {
    pthread_mutex_lock(&g_lock);
    sb_t b;
    if (sb_init(&b, 512)) {
        sb_appendf(&b,
            "{\"ts\":%llu,\"kind\":\"%s\",\"name\":\"%s\",\"ok\":%s,"
            "\"value\":\"0x%llx\",\"num\":%d,\"msg\":",
            (unsigned long long)now_ms(), kind, name ? name : "",
            ok ? "true" : "false", (unsigned long long)val, num);
        const uint8_t *m = (const uint8_t *)(msg ? msg : "");
        sb_append_json_str(&b, m, strlen((const char *)m), 512);
        sb_appends(&b, "}");
        emit_line_locked(&b);
    }
    pthread_mutex_unlock(&g_lock);
}

/* ---- hook table ---- */
typedef struct {
    const char *name;
    uintptr_t   ghidra_addr;
    void      (*fn)(void);
    void      **orig;
} cap_hook_t;

static cap_hook_t g_hooks[] = {
    { "req_log_bdc3308",     0x0bdc3308ull, hook_req_entry,     &g_orig_req     },
    { "resp_log_bdc67e8",    0x0bdc67e8ull, hook_resp_entry,    &g_orig_resp    },
    { "resp_adapt_be1efa0",  0x0be1efa0ull, hook_adapter_entry, &g_orig_adapter },
    { "state_load_d4e5f14",  0x0d4e5f14ull, hook_state_entry,   &g_orig_state   },
};

static int install_hooks(void) {
    int installed = 0;
    size_t n = sizeof(g_hooks) / sizeof(g_hooks[0]);
    for (size_t i = 0; i < n; i++) {
        cap_hook_t *h = &g_hooks[i];
        uintptr_t target = ghidra_to_runtime(h->ghidra_addr);
        if (!target) {
            LOGE("hook %s: bad target", h->name);
            emit_status("hook_install", h->name, 0, 0, -1, "bad target");
            continue;
        }
        void *stub = shadowhook_hook_func_addr((void *)target, (void *)h->fn, h->orig);
        if (!stub) {
            int err = shadowhook_get_errno();
            const char *msg = shadowhook_to_errmsg(err);
            LOGE("hook %s FAILED target=%p errno=%d (%s)", h->name,
                 (void *)target, err, msg ? msg : "?");
            emit_status("hook_install", h->name, 0, target, err, msg ? msg : "?");
        } else {
            LOGI("hook %s installed target=%p orig=%p", h->name,
                 (void *)target, (h->orig && *h->orig) ? *h->orig : NULL);
            emit_status("hook_install", h->name, 1, target, 0, "installed");
            installed++;
        }
    }
    return installed;
}

/* ---- private-state snapshot thread ---- */
static size_t g_snap_budget = 0;

/* returns 1 if copied, 0 otherwise */
static int snap_copy_file(const char *src, const char *dst, unsigned char *buf) {
    struct stat ss, ds;
    if (stat(src, &ss) != 0 || !S_ISREG(ss.st_mode)) return 0;
    if (ss.st_size < 0 || (uint64_t)ss.st_size > SNAP_MAX_FILE) return 0;
    if ((size_t)ss.st_size > g_snap_budget) return 0;
    if (stat(dst, &ds) == 0 && ds.st_size == ss.st_size && ds.st_mtime >= ss.st_mtime)
        return 0;
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return 0;
    int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) { close(in); return 0; }
    ssize_t r;
    int ok = 1;
    while ((r = read(in, buf, 65536)) > 0) {
        if (write_all_fd(out, buf, (size_t)r) != 0) { ok = 0; break; }
    }
    if (r < 0) ok = 0;
    close(in);
    close(out);
    if (!ok || stat(src, &ss) != 0) return 0;
    if (g_snap_budget >= (size_t)ss.st_size) g_snap_budget -= (size_t)ss.st_size;
    return 1;
}

static void snap_dir(const char *src, const char *dst, int depth,
                     unsigned char *buf, int *nfiles, size_t *nbytes) {
    if (depth > 8) return;
    DIR *d = opendir(src);
    if (!d) return;
    mkdir_p(dst);
    struct dirent *de;
    char sp[512], dp[640];
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        snprintf(sp, sizeof(sp), "%s/%s", src, de->d_name);
        snprintf(dp, sizeof(dp), "%s/%s", dst, de->d_name);
        struct stat st;
        if (lstat(sp, &st) != 0) continue;
        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            snap_dir(sp, dp, depth + 1, buf, nfiles, nbytes);
        } else if (S_ISREG(st.st_mode)) {
            if (snap_copy_file(sp, dp, buf)) {
                (*nfiles)++;
                if (st.st_size > 0) *nbytes += (size_t)st.st_size;
            }
        }
    }
    closedir(d);
}

static void *snapshot_thread(void *arg) {
    (void)arg;
    char pkg[128];
    get_pkg_name(pkg, sizeof(pkg));
    if (!pkg[0]) snprintf(pkg, sizeof(pkg), "%s", DEFAULT_PKG);
    const char *subs[] = { "files", "shared_prefs", "no_backup", "databases" };
    unsigned char *buf = (unsigned char *)malloc(65536);
    while (!g_out_ok) usleep(100000);
    for (;;) {
        if (buf && g_out[0]) {
            char base[256], dstbase[800];
            snprintf(base, sizeof(base), "/data/data/%s", pkg);
            snprintf(dstbase, sizeof(dstbase), "%s/private", g_out);
            mkdir_p(dstbase);
            g_snap_budget = SNAP_MAX_PASS;
            int nf = 0;
            size_t nb = 0;
            for (size_t i = 0; i < sizeof(subs) / sizeof(subs[0]); i++) {
                char s[512], d[860];
                snprintf(s, sizeof(s), "%s/%s", base, subs[i]);
                snprintf(d, sizeof(d), "%s/%s", dstbase, subs[i]);
                snap_dir(s, d, 0, buf, &nf, &nb);
            }
            pthread_mutex_lock(&g_lock);
            uint32_t seq = ++g_seq;
            sb_t b;
            if (sb_init(&b, 256)) {
                sb_appendf(&b,
                    "{\"ts\":%llu,\"kind\":\"snapshot\",\"seq\":%u,"
                    "\"files\":%d,\"bytes\":%zu}",
                    (unsigned long long)now_ms(), (unsigned)seq, nf, nb);
                emit_line_locked(&b);
            }
            pthread_mutex_unlock(&g_lock);
        }
        sleep(120);
    }
    return NULL;
}

/* ---- deferred hook installer (libAsphalt9.so maps after JNI_OnLoad) ---- */
static void *install_thread(void *arg) {
    (void)arg;
    int wait_i = 0;
    uint64_t start = now_ms();
    const uint64_t milestones[] = { 1000, 5000, 15000, 60000 };
    int mi = 0;
    for (;;) {
        uintptr_t b = find_lib_base("libAsphalt9.so");
        if (b) { g_base = b; break; }
        uint64_t el = now_ms() - start;
        int beat = 0;
        if (mi < 4 && el >= milestones[mi]) { beat = 1; mi++; }
        else if (mi >= 4 && el >= milestones[3] + (uint64_t)(mi - 3) * 60000ull) {
            beat = 1; mi++;
        }
        if (beat) emit_status("wait_lib", "libAsphalt9.so", 0, 0, (int)el, "not mapped yet");
        usleep(wait_i < 500 ? 20000 : 200000);
        wait_i++;
    }
    LOGI("libAsphalt9.so base B=%p (ELF vaddr 0)", (void *)g_base);
    emit_status("lib_base", "libAsphalt9.so", 1, g_base, 0, "mapped");

    pthread_mutex_lock(&g_lock);
    init_output_locked();
    pthread_mutex_unlock(&g_lock);

    /* NOTE: ShadowHook v2.0.1 does not export shadowhook_get_init_errno();
     * shadowhook_init() returns 0 (or SHADOWHOOK_ERRNO_OK) on success and an
     * error number otherwise. Do not reference shadowhook_get_init_errno here:
     * an unresolved symbol would make dlopen() of libalucap.so fail. */
    int r = shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);
    int sh_err = (r != 0) ? shadowhook_get_errno() : 0;
    const char *sh_msg = (r != 0) ? shadowhook_to_errmsg(sh_err) : "ok";
    if (r != 0) {
        LOGE("shadowhook_init r=%d errno=%d (%s)", r, sh_err, sh_msg ? sh_msg : "?");
        emit_status("shadowhook_init", "init", 0, 0, r,
                    sh_msg ? sh_msg : "?");
    } else {
        LOGI("shadowhook_init ok");
        emit_status("shadowhook_init", "init", 1, 0, 0, "ok");
    }

    g_ready = 1;
    int n = install_hooks();
    LOGI("installed %d/%zu hooks", n, sizeof(g_hooks) / sizeof(g_hooks[0]));
    emit_status("hooks_done", "install", n > 0, 0, n, "hooks installed");

    return NULL;
}

/* ---- JNI entry ---- */
JNIEXPORT void JNICALL Java_dev_alu_cap_CapInit_nativeSetDirs(
        JNIEnv *env, jclass cls, jstring jprimary, jstring jfallback) {
    (void)cls;
    char p[600] = "";
    char f[600] = "";
    if (jprimary) {
        const char *s = (*env)->GetStringUTFChars(env, jprimary, NULL);
        if (s) {
            snprintf(p, sizeof(p), "%s", s);
            (*env)->ReleaseStringUTFChars(env, jprimary, s);
        }
    }
    if (jfallback) {
        const char *s = (*env)->GetStringUTFChars(env, jfallback, NULL);
        if (s) {
            snprintf(f, sizeof(f), "%s", s);
            (*env)->ReleaseStringUTFChars(env, jfallback, s);
        }
    }
    pthread_mutex_lock(&g_lock);
    if (p[0]) snprintf(g_primary, sizeof(g_primary), "%s", p);
    if (f[0]) snprintf(g_fallback, sizeof(g_fallback), "%s", f);
    init_output_locked();
    pthread_mutex_unlock(&g_lock);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    LOGI("JNI_OnLoad: starting capture");
    pthread_mutex_lock(&g_lock);
    init_output_locked();
    pthread_mutex_unlock(&g_lock);
    pthread_t t;
    if (pthread_create(&t, NULL, install_thread, NULL) == 0) {
        pthread_detach(t);
    } else {
        LOGE("failed to create install thread");
    }
    if (pthread_create(&t, NULL, snapshot_thread, NULL) == 0) {
        pthread_detach(t);
    } else {
        LOGE("failed to create snapshot thread");
    }
    return JNI_VERSION_1_6;
}
