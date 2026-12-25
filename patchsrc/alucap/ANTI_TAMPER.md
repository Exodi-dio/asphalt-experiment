# Anti-Tamper Analysis — ALU v54.1.0a + Capture Build Mitigations

> Research basis: RESEARCH.md rounds 1–7 (local analysis), MC5 Bridge client-patches
> (proven Gameloft precedent), Fingerprint/Otukan/SANS repack-detection docs, Play
> Integrity verdict semantics. Generated 2026-12-25 (SAST).

## 1. What ALU actually has (from our own binary analysis)

| Layer | Evidence in v54.0.5a binary | Risk to capture build |
|---|---|---|
| **SafeDK** (`com.safedk.android.SafeDKApplication`) | Application class; ad-fraud SDK with runtime integrity hooks | MEDIUM — SafeDK does repack/tamper checks |
| **libgpdeku.so** | Google Play "Deku" — split-install + integrity helper | MEDIUM — verifies install legitimacy |
| **libpglarmor.so** | Gameloft "armor" — likely anti-tamper/anti-debug | HIGH — this is the one to watch |
| **Play Integrity / SafetyNet** | Referenced strings; client-side calls | HIGH if server-gated (see §3) |
| **Sentry telemetry** | `sentry.bar.gameloft.org/39` DSN embedded | LOW — reports crashes, doesn't block |
| **Foxy auth gateway (Janus)** | `AccessTokenExpiredRetryStrategy` etc. | MEDIUM — token flows may carry device attestation |
| **IAP signature check** | `X-InApp-Hash` header (MD5 body + secret) — MC5 precedent confirms same scheme | LOW for capture (we don't spoof purchases) |

**What we did NOT find** (rounds 1–7): code-section self-hashing loops, VM-based
obfuscation of the Foxy layer, or ptrace guards on the dispatcher. The Foxy RPC
registry is plaintext in .rodata — Gameloft does not treat the RPC layer itself
as secret. That's why hooking it is viable.

## 2. The capture build is deliberately LOW-FOOTPRINT

Alpha-04 does **not**:
- change any game logic byte (only adds an observation hook)
- alter network behavior (real servers, real TLS, real account)
- spoof purchases, currency, or state the server sees
- disable any security feature (SafeDK/Integrity stay fully functional)

It **only**:
- adds `libalucap.so` (observation-only hooks on the Foxy funnel)
- adds a `CapInit` smali hook at Application.onCreate
- writes logs to `/sdcard/ALU-DATA-MINE/`

This matters because **detection surface scales with behavior change**. A build
that only watches is far less likely to trip integrity checks than one that
mutates state. The Alpha-01/02/03 branch patches (offline forcing) are NOT in
this build — they come later (Alpha-05+), when we can pair them with targeted
anti-tamper neutralization.

## 3. Signature & Play Integrity — the real risk, and the plan

Re-signing with our own key changes the APK certificate. Consequences:

| Check | What happens | Mitigation |
|---|---|---|
| **Android install** | Works — any valid v2/v3 signature installs fine | none needed |
| **Play Integrity `UNRECOGNIZED_VERSION`** | App-installed-from-Play verdict fails (cert not in Play's records) | We do NOT request integrity verdicts for capture; game runs fine if server doesn't gate on it |
| **Server-side gating** | IF Gameloft's backend rejects non-Play clients, login fails | **MC5 precedent: Gameloft servers did NOT verify license/Play Integrity** (documented in MC5 bridge client-patches: "серверы Gameloft их не проверяли"). Same publisher, same Foxy-era stack → likely same policy for ALU. |
| **SafeDK repack check** | May flag modified APK | If it blocks: patch SafeDK's verdict callback (single function, smali-level, like MC5's Didomi spec) |
| **libpglarmor.so** | Unknown behavior | **First Ghidra task for v54.1.0a**: analyze this lib specifically. If it self-checks libAsphalt9.so hashes, our additive hook must avoid touching checked sections OR we neutralize the checker (like MC5's `X509_verify_cert → return 1`). |

### Fallback ladder if the game refuses to boot patched:
1. **Log-only build, no hook**: patch ONLY the Application class to copy
   `libAsphalt9.so`'s Foxy registry + run a *separate* analysis — zero runtime
   hooks, zero signature-visible changes to the .so.
2. **SafeDK/armor neutralization**: smali-patch their verdict functions to
   always-return-clean (proven MC5 technique).
3. **Capture on a secondary account**: you said you're not modding your main
   account — capture build runs on a burner Gameloft account. Ban risk contained.

## 4. Why the game won't "catch on" to passive capture

The Foxy funnel hook is **read-only observation**:
- it reads the payload pointer the game already built
- it writes to OUR log file, not to any game structure
- the hook trampoline executes the original instructions before/after
  (Dobby relocates them) — the game's control flow is byte-identical in behavior
- no timing-sensitive path is touched (logging is off the critical render path;
  Foxy RPCs are network-bound, microseconds of logging are invisible)

Anti-cheat systems look for *behavioral anomalies* (impossible currency, speed
hacks, state injection). A passive logger produces none. The server sees a
completely normal session.

## 5. Verdict

**Capture build risk: LOW.** Observation-only + MC5 precedent (same publisher
shipped a full server-bridge without server-side integrity gating) + burner
account as backstop. The dangerous patches (offline forcing, state injection,
economy mutation) are deferred to Alpha-05+, where we'll have both the protocol
data AND a Ghidra pass on libpglarmor.so/SafeDK to neutralize whatever bites.
