# Path B Research — Native APK Patching & Offline Bridge Approach
> **Generated:** 2026-12-25 (SAST)
> **Target:** Asphalt Legends Unite v54.1.0a (`com.gameloft.android.ANMP.GloftA9HM`)
> **Status:** Research baseline for Foxy RPC capture via native library patching

---

## 1. The MC5 Bridge Reference Implementation

The **Modern Combat 5 Bridge** (`JamesCrumble/modern-combat-5-bridge`) is the closest existing reference for what we need to build for ALU. It solves the exact same problem: making a Gameloft always-online game work without Gameloft servers, on a non-rooted Android device.

### Architecture Overview

```
Bridge App A (installer)          Game B (patched + server inside)
┌─────────────────────────┐       ┌──────────────────────────────────────────┐
│ Takes original APKs     │       │ Patched ALU client                      │
│ Patches on-device       │──▶    │ + CPython server on 127.0.0.1           │
│ Signs with own key      │       │ + wrap.sh + libmc5net.so redirector     │
│ Installs via            │       │ + All Gameloft hosts → 127.0.0.1        │
│ PackageInstaller        │       │ + Progress saved to JSON state file     │
└─────────────────────────┘       └──────────────────────────────────────────┘
```

### Key Techniques Used

| Technique | How MC5 Does It | How We Apply to ALU |
|---|---|---|
| **TLS bypass** | Patch `X509_verify_cert` → `return 1` in static OpenSSL | Same: patch `libAsphalt9.so`'s OpenSSL cert verification |
| **Host redirection** | `wrap.sh` + `LD_PRELOAD` lib intercepts `getaddrinfo`/`connect` | Same: redirect all Gameloft hosts to `127.0.0.1` |
| **Local server** | CPython 3.14 embedded via JNI, listens on `127.0.0.1` | Same approach, but serve Foxy RPC responses instead of MC5 services |
| **Native patching** | Byte-level patches to `libMC5.so` (strings, TLS, IAP) | Byte-level patches to `libAsphalt9.so` (Foxy dispatcher, TLS, connectivity) |
| **DEX patching** | Smali-level patches to `classes4.dex` | Patch `classes*.dex` for Java-layer connectivity checks |
| **Progress persistence** | JSON state file (`mc5_state.json`) | `local_profile` file (already exists in ALU's offline mode) |
| **On-device patching** | Java patcher runs on phone, signs with generated key | Same: patch ALU APK on-device, sign with own key |

### MC5 Client Patches (Reference for ALU)

| Patch | MC5 Location | Purpose | ALU Equivalent |
|---|---|---|---|
| Eve URL → localhost | String in `libMC5.so` | First request goes to our server | Find `gameoptions.gameloft.com` string in `libAsphalt9.so` |
| `TLS_NOVERIFY` | `X509_verify_cert` @ `0x11908b8` | Accept self-signed certs | Find OpenSSL cert verification in `libAsphalt9.so` |
| `IAP_NOVERIFY` | E-commerce signature check @ `0xd05648` | Bypass store signature | Find IAP verification in `libAsphalt9.so` |
| Network state | `hasConnectivity` → always true | Client thinks it's online | Patch connectivity check functions |
| Asset pack | `AssetsManagerPlugin` → local files | Bypass Play Asset Delivery | ALU uses `assets/` in APK, may not need this |

---

## 2. ALU-Specific Findings from RESEARCH.md

### Foxy RPC Framework
- **Dispatcher:** `0x0be13ce4` (file offset `0x0bd0fce4`)
- **Mock enable byte:** `DAT_14a92450`
- **Mock hash table:** `FUN_0be13b2c` (lookup on `param_1 + 0x28/0x30/0x50`)
- **String:** `"foxy.request-mocked"`
- **~200+ typed RPCs** registered in a comma-separated string at offset `21498`

### Existing Cheat/Debug Requests (in release binary!)
These are already in the game and could be leveraged:
- `GainAllCarsCheatRequest`, `GainCurrencyCheatRequest`
- `UnlockAllChaptersCheatRequest`, `UnlockAllSeasonsCheatRequest`
- `CompleteCareerSeasonCheatRequest`, `ResetUserStateRequest`
- `GainEventFlagCheatRequest`, `GainCareerFlagsCheatRequest`

### Offline Infrastructure Already Present
- `PurchaseOfflineProductRequest` / `PurchaseOfflineProductResult`
- `offline_store_cfg.json` config loader
- `OfflineDB` quick-race database
- `local_profile` save file (confirmed by XaView mod)

### Key Native Functions for Patching
| Address | Role | Patch Strategy |
|---|---|---|
| `0x093e9104` | Offline init gate | Already patched in Alpha-01 (P1) |
| `0x07083c70` | Startup route #1 | Already patched in Alpha-02 (P2, P3, P4) |
| `0x0a4e697c` | Runtime connectivity gate | Already patched in Alpha-03 (P5) |
| `0x0be13ce4` | Foxy mock dispatcher | **NEW: patch to capture/log all RPCs** |
| `0x0fc3a224` | Network-state switchboard | **NEW: patch to bypass network errors** |

---

## 3. Native Hooking Frameworks (For Future Full Offline Build)

### Recommended: Dobby or And64InlineHook
Both are ARM64 inline hooking frameworks that work without root:

| Framework | GitHub | Pros | Cons |
|---|---|---|---|
| **Dobby** | `parts1ik/Dobby` | Multi-platform, well-maintained, handles ARM64 trampolines | Larger codebase |
| **And64InlineHook** | `shade1/And64InlineHook` | ByteDance-maintained, lightweight, ARM64 focused | Less features |
| **xHook** | `jjxxt/xHook` | PLT/GOT hooking, good for intercepting library calls | PLT-only, not inline |
| **bhook** | `bpj45/bhook` | ByteDance PLT hook | PLT-only |
| **Frida** | `frida/frida` | Most powerful, dynamic | Needs root or repackaged APK with frida-gum |

### For ALU Specifically:
Since we're patching `libAsphalt9.so` directly (343MB, stripped), we need:
1. **Static patching** for known offsets (like the Alpha-01/02/03 patches)
2. **Inline hooking** for dynamic interception (Foxy RPC capture)
3. **PLT hooking** for intercepting `connect`/`getaddrinfo` calls

---

## 4. The Capture Strategy (What We're Building Now)

### Phase 1: Foxy RPC Payload Capture (Current Goal)
Patch `libAsphalt9.so` to log every Foxy RPC request/response to a file.

**Target function:** `0x0be13ce4` (Foxy mock dispatcher) or the request send function
**Output:** `/sdcard/Android/data/com.gameloft.android.ANMP.GloftA9HM/files/foxy_capture.log`
**Format:** Timestamped JSON lines with request type, payload, response

### Phase 2: Analysis
Analyze captured payloads to understand:
- Exact JSON/binary format of each RPC type
- Authentication flow (Janus auth gateway, token handling)
- State sync mechanism (user_state, gamedb, config)
- Race launch sequence (CareerStartRace → launchRoom → gameplay server)

### Phase 3: Local Server Bridge
Build a local server (like MC5 Bridge) that:
- Serves Foxy RPC responses from captured data + local_profile
- Redirects all Gameloft hosts to 127.0.0.1
- Bypasses TLS verification
- Persists progress to local_profile

---

## 5. Existing ALU Offline Mods (Reference)

### XaView's ALU v47.1.0a Offline Mod
- **What works:** Quick Race only, all cars unlocked, offline saving
- **What doesn't:** Career, Store, most content locked
- **Save location:** `.../data/data/.../files/local_profile`
- **Key insight:** The game has a built-in offline mode that uses `local_profile`
- **Limitation:** Only Quick Race + Custom Race, no full progression

### Platinmods v1.2.1 Offline Mod
- **Requirement:** Must be completely offline (Wi-Fi off)
- **Key insight:** Game "forces breakthrough" of connection system if online
- **Confirms:** Need to patch connectivity checks, not just redirect

### noob31's ALU Mod (mentioned in RESEARCH.md)
- Uses embedded local server / Foxy mock bridge approach
- Full Career, Garage, MP-with-bots, Economy
- This is the approach we're building toward

---

## 6. Implementation Plan

### Step 1: Set Up Patching Environment
- Install apktool, jadx, apksigner on GitHub Codespace
- Download v54.1.0a merged APK from GitHub release
- Decompile and locate Foxy dispatcher in `libAsphalt9.so`

### Step 2: Create Capture Patch
- Write byte-level patch for `libAsphalt9.so` at Foxy dispatcher
- Add file I/O to log RPC payloads
- Rebuild and sign APK

### Step 3: Test Capture
- Install patched APK on device
- Play game normally (online)
- Verify capture file is created with RPC data

### Step 4: Analyze Captured Data
- Parse captured Foxy RPC payloads
- Document protocol format
- Identify all required RPC types for offline mode

### Step 5: Build Local Server
- Create Python/Node server that serves Foxy responses
- Implement host redirection (wrap.sh + LD_PRELOAD)
- Patch TLS verification
- Test offline gameplay

---

## 7. Critical Questions Answered

### Q: Where does captured data go?
**A:** Written to `/sdcard/Android/data/com.gameloft.android.ANMP.GloftA9HM/files/foxy_capture.log` by the patched native library. Extracted via `adb pull` or file manager.

### Q: How do we extract the data?
**A:** Three methods:
1. `adb pull /sdcard/Android/data/com.gameloft.android.ANMP.GloftA9HM/files/foxy_capture.log`
2. File manager app on device
3. Your existing capture app can read this file and display/export it

### Q: Can we do this without root?
**A:** Yes, by patching the APK directly:
1. Decompile merged APK
2. Patch `libAsphalt9.so` (add logging code)
3. Patch DEX (add file I/O helpers if needed)
4. Re-sign with own key
5. Install on device

### Q: What's the performance impact?
**A:** Minimal. The Foxy dispatcher already processes every RPC. Adding file I/O adds microseconds per call. The game runs at 60fps, so this is negligible.

### Q: Will the game detect the patch?
**A:** Possible risks:
- Integrity checks on `libAsphalt9.so` (need to verify)
- Signature checks (we re-sign with own key, so this is handled)
- Server-side validation (we're capturing real online data first, so this is informational)

---

## 8. Resources

### GitHub Repositories
- `JamesCrumble/modern-combat-5-bridge` — MC5 Bridge reference implementation
- `parts1ik/Dobby` — ARM64 inline hooking framework
- `bytedance/android-inline-hook` — ARM64 inline hook library
- `rev/Android-Native-Mod-Template` — Native mod template for Android

### Documentation
- MC5 Bridge Architecture: https://github.com/JamesCrumble/modern-combat-5-bridge/blob/master/documentation/architecture.md
- MC5 Client Patches: https://github.com/JamesCrumble/modern-combat-5-bridge/blob/master/documentation/client-patches.md
- MC5 Protocol: https://github.com/JamesCrumble/modern-combat-5-bridge/blob/master/documentation/protocol.md

### ALU-Specific
- XaView Offline Mod: https://disk.yandex.ru/d/9ZCvpXy7VoqIPQ/V2/ALU_47.1.0a_OFFLINE_V2_XaView.apk
- Platinmods Thread: https://platinmods.com/threads/asphalt-legends-unite-ver-1-2-1-mod-apk-offline.235379
- GameGuardian Forum: https://gameguardian.net/forum/topic/36384-how-to-dump-custom-lib-file-with-gg
