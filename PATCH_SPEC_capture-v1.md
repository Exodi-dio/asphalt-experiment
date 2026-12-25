# Capture Patch Spec — Foxy RPC Logger (v1)
> **Target:** `libAsphalt9.so` from `com.gameloft.android.ANMP.GloftA9HM v54.1.0a` (merged, AntiSplit)
> **APK SHA-256:** `aa243dac9777c579ed1ea03a04b110b022d7ec4fd9ad6402abc9c3f6f13edd06`
>
> ### ✅ v54.1.0a VERIFIED (CI run 51844103443, 2026-12-25)
> - **libAsphalt9.so size:** `343,690,424` bytes (v54.0.5a was 343,606,264 — +84KB, layout shifted as predicted)
> - **libAsphalt9.so SHA-256:** `72b8de4070ff898edaa7789bebb644ec27563dff750bf9707b48527cb6c08e96`
> - **Artifact:** `libAsphalt9-v54.1.0a` (ID 17870534753) on asphalt-experiment
> - **Anchor strings CONFIRMED present (file offsets from `strings -t x`):**
>   - `Unable to read cached offline user state and game db.` @ `0x50e6b57`
>   - `Successfully loaded user state` @ `0x518c81a`
>   - `foxy.request-mocked` @ `0x52629c9`
>   - `gameoptions.gameloft.com` @ `0x5105098`
> - These offsets are the Ghidra re-anchoring starting points (xref from string → function).
> **NOTE:** All offsets below are from the **v54.0.5a** analysis rounds. v54.1.0a is a minor bump
> but binary layout WILL have shifted. **Every offset must be re-verified in Ghidra/REA before patching.**
> This spec defines the *what* and *where-to-look*; the codespace round will pin exact bytes.

---

## 1. Capture Design

### Log destination
```
/sdcard/ALU-DATA-MINE/foxy_<timestamp>.log        ← main RPC capture (text, JSON-lines)
/sdcard/ALU-DATA-MINE/foxy_<timestamp>.bin        ← raw binary payloads (if JSON parse fails)
/sdcard/ALU-DATA-MINE/capture.log                 ← patch-internal status/errors
```
User creates `/sdcard/ALU-DATA-MINE/` manually before first run. Patch creates files inside it,
falls back to `getExternalFilesDir()` if `/sdcard/ALU-DATA-MINE` is missing (logs the fallback in capture.log).

### What gets logged (per RPC)
```json
{"ts":1766688000123,"dir":"REQ","type":"BuyCarRequest","payload_hex":"...","payload_utf8":"...","len":342}
{"ts":1766688000456,"dir":"RES","type":"BuyCarResult","payload_hex":"...","payload_utf8":"...","len":1024,"ok":true}
```
- `payload_utf8`: printable strings extracted from the payload (first 2KB) — works even if the
  payload is binary, because Foxy types are registered as comma-separated strings in .rodata and
  the payload usually embeds the type name.
- `payload_hex`: full payload bytes, hex-encoded. This is the ground truth for protocol reconstruction.
- Rotation: new file per game session (detect via the offline-init gate at startup).

---

## 2. Patch Sites (from RESEARCH.md, v54.0.5a addresses — MUST re-verify)

### Site A — Foxy request send (PRIMARY CAPTURE POINT)
- **Where:** the function that serializes + sends a typed Foxy `*Request` before it hits the network.
- **v54.0.5a anchor:** mock dispatcher `ram:0x0be13ce4` / file `0x0bd0fce4`
  (`"foxy.request-mocked"` string, hash-table lookup on `param_1+0x28/0x30/0x50`).
- **Method:** find the *send* path (not the mock path) in v54.1.0a via xrefs to the RPC registry
  string (v54.0.5a offset `21498`, ~200 typed names). Locate the common dispatcher all
  `*Request` types funnel through, inline-hook its entry: save x0–x7 + payload pointer,
  call our logger, then execute original.
- **Fallback if no single funnel:** hook each of the highest-value types individually:
  `CareerStartRaceRequest/Result`, `CareerFinishRaceRequest`, `BuyCarRequest/Result`,
  `UpgradeCarStatLevelRequest`, `InstallUpgradeItemRequest`, `user_state` sync,
  session/login handshake (Janus auth), `ResetUserStateRequest`.

### Site B — Response receive
- Same funnel, on the result-dispatch side (`*Result` types), so every response is paired
  with its request in the log.

### Site C — Offline state cache writer (BONUS, high value)
- **Where:** wherever the game caches `user_state` / `gamedb` locally (the strings
  `"Successfully loaded user state"` @ `ram:0x0d4d8de8` and
  `"Unable to read cached offline user state and game db."` @ `ram:0x093e9104` region).
- **Why:** the cache file IS the server's authoritative state in serialized form.
  Capturing it + the RPC that produced it = a replayable offline seed.

### Site D — TLS_NOVERIFY (only if we later redirect to 127.0.0.1; NOT needed for capture)
- Skip for v1. Capture runs against real servers; no cert changes needed.

---

## 3. Implementation (codespace)

1. **Re-verify binary:** sha256 of `lib/arm64-v8a/libAsphalt9.so` inside the v54.1.0a APK;
   diff size vs v54.0.5a (`343,606,264` bytes). Re-run REA/Ghidra on ONLY this .so.
2. **Locate anchors by string xref** (offsets drift between versions, strings don't):
   - `"foxy.request-mocked"` → mock dispatcher region
   - the comma-separated RPC registry string → all request type names
   - `"Successfully loaded user state"` → state cache writer
3. **Find code cave** in the .text section (zero-filled gaps between functions) OR
   build a small `libalucap.so` and hook via the DEX layer (`System.loadLibrary` in a
   patched Application/smali class) — the `libalucap.so` route avoids risky in-place
   code insertion in a 343MB stripped binary and is **recommended**.
4. **Logger .so** (C, NDK r27, arm64):
   - `Android.mk`/CMake build in codespace
   - Inline-hook the funnel via Dobby or And64InlineHook (both already referenced in
     PATH_B_RESEARCH.md)
   - Write JSON-lines to `/sdcard/ALU-DATA-MINE/` (needs MANAGE_EXTERNAL_STORAGE or
     use app's external files dir + user copies out)
5. **DEX patch:** add `dev.alu.cap.CapInit` smali class, call `System.loadLibrary("alucap")`
   from the patched `SafeDKApplication` (or earliest activity), + manifest permissions
   (`MANAGE_EXTERNAL_STORAGE`, keep everything else identical).
6. **Repack + sign:** apktool b → apksigner v3, keystore from `alu-builds` release
   (`alu-signing.keystore` — same key as Alpha builds so updates install over each other).

---

## 4. Is the extracted data useful? (Honest assessment)

**Yes — with one caveat.** What makes it useful:

| Captured artifact | Why it's useful |
|---|---|
| RPC type registry + call order | Tells us EXACTLY which server calls each action makes → the dependency graph we must mock |
| Request payloads (hex) | Shows what the client sends → we can replay/modify it |
| Response payloads (hex) | **The critical piece** — server-authoritative state (user_state, gamedb, config) in its real serialized form |
| Session/login handshake | Auth flow map; what tokens/sessions the client demands before it lets you play |
| Race launch chain | `CareerStartRace → launchRoom → gameplay-server info` — the exact struct the offline build lacks (Alpha-03 wall) |

**The caveat:** Foxy payloads are likely **binary typed structs**, not JSON (the
`JWebResultAdapter` name suggests *some* JSON, but the RPC registry is typed). Raw hex dumps
are still useful because:
1. The game itself parses them — Ghidra decompilation of the parse functions (which we
   already have partial coverage of, rounds 1–7) gives us the struct layouts.
2. Hex dump + parser decompile = reconstructable schema. That's how you build a mock server
   that returns byte-perfect responses.
3. The `payload_utf8` field will expose embedded strings (type names, IDs) that anchor
   struct boundaries even without full schema recovery.

**What it does NOT give us:** server-side secrets (signing keys, HMAC salts). But we don't
need them — we're building a *client-side* offline mode, not spoofing Gameloft. The MC5
bridge proves a local server + patched client needs zero server secrets.

**Bottom line:** capture data + existing Ghidra rounds + `local_profile` format (XaView)
= everything needed for the Foxy mock bridge (Option 2 / noob31 approach in RESEARCH.md).

---

## 5. Execution order (once APK upload completes)

1. Codespace: download slices from `v54.1.0a-merged` release, reassemble, verify SHA-256 `aa243dac…06`
2. Extract `lib/arm64-v8a/libAsphalt9.so` only (no full REA session needed)
3. Ghidra: string-xref the anchors above, confirm/correct offsets → update this spec to v2
4. Build `libalucap.so` logger + Dobby hooks
5. Patch DEX + manifest, repack, sign (Alpha-04)
6. Fetch to phone via `fetch-build.sh` (chunked, resumable — phone-load rule)
7. User: create `/sdcard/ALU-DATA-MINE/`, install, play online normally, harvest logs
