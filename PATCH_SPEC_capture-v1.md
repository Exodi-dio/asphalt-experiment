# Capture Patch Spec — Foxy RPC Logger (v2, implemented)

> **Target:** `libAsphalt9.so` from `com.gameloft.android.ANMP.GloftA9HM v54.1.0a` (merged, AntiSplit)
> **APK SHA-256:** `aa243dac9777c579ed1ea03a04b110b022d7ec4fd9ad6402abc9c3f6f13edd06`
> **libAsphalt9.so:** `343,690,424` bytes, SHA-256 `72b8de4070ff898edaa7789bebb644ec27563dff750bf9707b48527cb6c08e96`
> **Status:** v1 placeholder spec replaced by verified v54.1.0a addresses below (FoxyFunnel54, scan54d, callers54-extra, quickxref-extra). Implementation: `patchsrc/alucap/alucap.c` (private repo: `capture/native/alucap.c`).

## 1. Address model (verified vs v54.1.0a ELF headers)
- ELF `p_vaddr=0 / p_offset=0` mapping exists (LOAD0), so runtime start `B` = offset-0 mapping start of `libAsphalt9.so` in `/proc/self/maps`.
- Ghidra image base = `0x100000`: `Ghidra = ELF_vaddr + 0x100000`.
- `runtime_addr = B + (Ghidra - 0x100000) = B + ELF_vaddr`.

## 2. Hook sites (ELF vaddr / Ghidra)
| Hook | ELF | Ghidra | ABI / what we read |
|---|---|---|---|
| Request logger | `0x0bcc3308` | `0x0bdc3308` | x0 = Request*. Called unconditionally from JWeb send `0xbce7884` @ `0xbce7b74` (and mock builder). Payload custom string @ `+0x200` (ptr +0x200, u32 len +0x20c); req-id libc++ string @ `+0x20`; enum u32 @ `+0x28`; second custom string @ `+0x458`. |
| Response logger | `0x0bcc67e8` | `0x0bdc67e8` | x0 = JWebResult*, x1 = Request*, w2 = flag. Called unconditionally at end of send `0xbce7884` @ `0xbce8d74`. Code u32 @ `+0x20`, bool @ `+0x28`, effective-url custom string @ `+0x48`, err string @ `+0x58`, body custom string @ `+0x90` (ptr +0x90, u32 len +0x9c), second string @ `+0xa0`. |
| JWebResultAdapter | `0x0bd1efa0` | `0x0be1efa0` | x8 = sret, x0 = service, x1 = JWebResult*, x2/x3 = callbacks. Called from wrappers `0xbd1eea4` / `0xbd1f9f0`. Backup response capture (same JWebResult layout; body @ +0x90/+0x9c). **x8 MUST be preserved.** |
| State loader | `0x0d3e5f14` | `0x0d4e5f14` | `void (long mgr, long state, long, undefined4*, ulong)`; logs args only. Called from `0xd3e5eb8`. |

Non-hooked but observed: `0xbce7884` (sret; JWeb send, builds response), `0x0bcc388c` (request telemetry builder), `0x0bcc3308` called from mock builder `0xbd212e4`.

## 3. Struct layout notes (verified from decompile/disasm)
- Custom 16-byte Foxy/JTL string: `char* data @+0x00; u32 length @+0x0c` (used for request payload, response body, urls, etc.).
- libc++ `std::string`: byte0 & 1 == 0 → short (`len = byte0>>1`, data at `+1`); else long (`size @+8`, `ptr @+16`).
- `JWebResult`: `+0x18` shared_ptr, `+0x20` u32 status/code, `+0x28` bool, `+0x48` custom string, `+0x58` custom string, `+0x90` body custom string (+0x9c len), `+0xa0` custom string, `+0x250..+0x270` perf/timing fields.
- `Request`: `+0x20` req-id (libc++ string), `+0x28` enum (1/4), `+0x30` form object, `+0x200` payload custom string (+0x20c len), `+0x398` headers map, `+0x458` custom string, other offsets `+0x210/+0x218/+0x220/+0x26c/+0x2cb`.

## 4. Implementation (Alpha-04)
- **libalucap.so** (NDK r27, arm64-v8a) linked dynamically against **libshadowhook.so** v2.0.1 (ByteDance ShadowHook, `SHADOWHOOK_MODE_UNIQUE`). `shadowhook_hook_func_addr(target, replacement, &orig)`.
- **Naked asm trampolines** preserve x0–x10 + x30, call the C observer with original registers, restore, then `br` to the ShadowHook orig stub. This preserves x8 (sret) and all argument registers exactly.
- **Deferred install**: `JNI_OnLoad` spawns a detached poll thread; `libAsphalt9.so` may not be mapped yet when `CapInit.init()` loads the library (called before `super.instantiateApplication`). Thread polls `/proc/self/maps` for the offset-0 mapping (20 ms early, 200 ms later), then initializes ShadowHook and installs the 4 hooks.
- **Safety**: every nested pointer is validated against a cached readable-memory map table (`/proc/self/maps`); payload length capped at 16 MB; raw writes streamed directly from game memory; re-entrancy guard + mutex around capture writes; errors logged to logcat and JSONL.
- **Output** (`/sdcard/ALU-DATA-MINE`, fallback `…/Android/data/com.gameloft.android.ANMP.GloftA9HM/files/ALU-DATA-MINE`):
  - `foxy_capture.jsonl` — event log: `session_start`, `hook_install`, `req`, `resp`, `respadp`, `state_load`, `snapshot`.
  - `raw/{req,resp,respadp}-<session>-<seq>.bin` — full raw payload bytes.
  - `private/{files,shared_prefs,no_backup,databases}/…` — periodic snapshot of app-private state files (every 120 s, ≤16 MB/file, ≤128 MB/pass, unchanged files skipped).
- JSONL `req` record: `ts, seq, enum, len, len_ok, id_ok, id, url_len, url, file, preview` (preview = first 600 bytes JSON-escaped ASCII).
- JSONL `resp`/`respadp` record: `ts, seq, code, flag, len, len_ok, len48, len58, lena0, url, err, s2, file, preview`.
- **Capture build packaging**: manifest patch (`appComponentFactory → dev.alu.cap.CapInitFactory`, `MANAGE_EXTERNAL_STORAGE`) via `scripts/axml_patch.py`; injected `classes13.dex` (`dev.alu.cap.CapInit` / `CapInitFactory`); adds `lib/arm64-v8a/libalucap.so` + `libshadowhook.so`; re-signed with `alu-signing.keystore` (same key as Alpha builds, installs over them).

## 5. Known caveats / expectations
- User must grant **All files access** (MANAGE_EXTERNAL_STORAGE) to the app for `/sdcard/ALU-DATA-MINE` direct writes; otherwise data lands in the app external files fallback dir above.
- First Foxy requests could fire before `libAsphalt9.so` is mapped + hooks installed (poll starts immediately; typical login/title traffic happens seconds later).
- Raw payloads may be JSON or binary typed structs; raw `.bin` files are ground truth, JSONL previews are for quick viewing.
- No anti-tamper neutralization, no game logic/network changes, no cheats. SafeDK/Play Integrity untouched.
- State cache writer function itself is not hooked (not needed): the private-files snapshot captures the on-disk `user_state`/`gamedb`/`config` files + loader invocation timestamps.

## 6. Verification trail
- FoxyFunnel54 Ghidra run `51923072453`; callers54 `51939907169`; callers54-extra `51940550009`; quickxref-extra `51940552911`; scan54d `51941199274` (callers + disasm of send chain/wrappers).
- Build pipeline: `rea-mcp-launcher/.github/workflows/alpha04-build.yml` (downloads verified source slices, patches, repacks, signs, splits into 50 MB `alpha-slice-NNN`, publishes to private release `alu-alpha04`).
- Fetch script: `~/fetch-alpha.sh` (chunked resumable download to `/sdcard/Download/`).

## 7. Hardening (Alpha-04b, after first on-device launch created no folder)
- Capture directories are now created immediately in `JNI_OnLoad` (no longer waiting for `libAsphalt9.so`) and again when Java calls `CapInit.nativeSetDirs(primary, fallback)` after `Application` instantiation.
- Recursive `mkdir_p()` creates missing parent directories (the original single `mkdir()` failed with ENOENT when `…/Android/data/<pkg>/files/` did not yet exist).
- `CapInit.java` creates the fallback `ALU-DATA-MINE` dir via `getExternalFilesDir(null)` and writes `startup-java.txt` (load status + resolved paths) so capture-layer startup is observable even if `libalucap.so` fails to load.
- Native status events in `foxy_capture.jsonl`: `session_start` (with output dir + failed-attempt errno list), `wait_lib` heartbeats (1s/5s/15s/60s, then every 60s), `lib_base`, `shadowhook_init`, `hook_install`, `hooks_done`.
- `g_ready` is set before installing hooks so requests during hook installation are captured.
