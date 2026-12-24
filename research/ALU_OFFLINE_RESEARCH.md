# Asphalt Legends Unite — Offline Modding Research Dossier

**Project:** Exodi-dio/asphalt-experiment — "make Asphalt Legends Unite playable fully offline"
**Target build:** `com.gameloft.android.ANMP.GloftA9HM` v54.0.5a (versionCode 5400051, build identifier `Singular-v12.9.1-ac1e99ab.master`, build date 2025-07-02)
**APK SHA-256:** `50d684fe5a757a89cf493b9453bc7db10eece53fa31467f04da6659d7d2d1374` (4,234,910,413 bytes — annotated "antisplit", single monolithic APK)
**Research date:** 2026-12-24
**Status of findings:** all prior device tests reached only partial offline launch; no approach so far produced a working offline session. This dossier is the source-of-truth for planning attempt #7. Sections are delimited by what is **observed** (from artifacts on disk), **derived** (computed here from those artifacts), and **external** (public web sources).

---

## 1. Executive summary — why the game is hard to take offline

1. **The game client is an online-first live-service architecture.** Almost every menu, economy action, and race start is a request/response against Gameloft's back end ("Foxy" service framework) plus a **gameplay server** reached over **UDP** after a launch handshake that explicitly requires the launch response to carry gameplay-server connection info (IP/port) — the client has a hard check "Launch response carries no gameplay-server connection info" and "Gameplay-server connection info carries no UDP port".
2. **An offline mode exists inside the shipping binary but is gated by far more than connectivity.**
   - Service state enum: `Online, Connecting, Busy, Offline, OfflineMode, Terminating` (string at `ram:052800aa` / FUN_0a110888).
   - Offline UI templates exist: `/A24_GENERIC_POPUPS/A24_GENERIC_POPUPS_OFFLINE_MODE`, `A24_GENERIC_POPUPS_OFFLINE_WARNING`, `/A24_OPTIONS_SCREEN/A24_OPTIONS_OFFLINE_MODE_SCREEN`, `/A24_LOADINGS_PRERACE_SCREEN/A24_OFFLINE_LOADING_PRERACE_SCREEN(_CHASE)`, `/A24_BOTTOMBAR_TEMPLATES/A24_BOTTOMBAR_GARAGE_OFFLINE_QUICK_RACE`, `/A24_INGAME_INTRO/A24_INGAME_INTRO_offline`, `A24_PAUSE_PLAYMODE_OFFLINE_FLAGS`.
   - A complete **Offline Quick Race** subsystem exists natively: `/libs/OfflineDB/Offline Database`, user quick-race DB stream, `OfflineMsgQueue`, `offline_store_cfg.json`, `offlineQuickRaceState`, `OfflineQuickRaceEventData`, `LastOfflineQuickRaceEventVisited`, `offlineQuickRaceUnlockedPopup`, `offlineQuickRaceUnlockedPopup`, `OfflineQuickRaceWidget`, `OfflineQuickRaceEventInfoWidget`, `OfflineQuickRaceEventFlagsContainerWidget`, `offlinePurchasedAmounts`, `offline_item_id`, `PurchaseOfflineProductRequest/Result`, `OptionsOfflineModeWindow redirection to {}`.
   - A **client-side mock server framework ("Foxy Mox / MockManager")** is compiled into the game: `libs/Foxy/src/mox/MockManager.cpp`, `/business-logic/clientMocksGameConfig/`, `foxy.request-mocked`, `mocked-request`, `mock-request-helper`, `MockTournamentMatchCheat`, `debugMockClubPointsIncrement`. This is the developer's own mock layer for Foxy requests — the most promising built-in lever for making API traffic resolve locally.
3. **The prior six attempts all patched only 4–5 `libAsphalt9.so` branch instructions** (startup routing + one connectivity gate). That is nowhere near enough surface area for a full offline title: the client keeps demanding server data after those gates open. The patch history reached "prerace reached offline then CONNECTION ERROR — NO INTERNET CONNECTION AVAILABLE" (alpha01/02) and then stalled at a loading-screen server demand.

---

## 2. Artifact inventory (everything on disk / in cloud right now)

### 2.1 Cloud assets (GitHub)

| Location | Contents | Size |
|---|---|---|
| `Exodi-dio/asphalt-experiment` release **`vanilla-apk`** (public) | 85 slices `apk-slice-000..084` (`manifest.json`, `sha256.txt`), the full v54.0.5a APK | 4.23 GB |
| `Exodi-dio/asphalt-experiment` release **`alu-state-capture-v0.1.0-pre`** | `app-debug.apk` — "ALU State Capture" v0.1.0 pre (Kotlin VPN packet/SNI/DNS capture app, package `dev.alu.statecapture`) | 5.68 MB |
| `Exodi-dio/asphalt-experiment` branch **`alu-state-capture`** | Android project: `PcapWriter.kt`, `FlowLogger.kt`, `PacketParser.kt`, `AluVpnService.kt`, `MainActivity.kt`, CI `build-apk.yml` (Gradle 8.7 / Java 17) | — |
| `Exodi-dio/rea-mcp-launcher` release **`analysis-targets`** (private) | 43 × `apk-slice-*` + `manifest.json` (same APK, SHA-256 verified), `essentials.tar` (885,340,160 B, sha256 `37344707…81c4`), `essentials-manifest.json` | 5.12 GB |
| `Exodi-dio/rea-mcp-launcher` release **`alu-builds`** (private) | `alu-offline-alpha-03.part-001..003` + `parts.json`, `alu-offline-alpha-03-patch-report.json`, `…apksigner-verify.txt`, `…sha256.txt`, `alu-signing.keystore` (experimental, pass `alu-alpha`) | 4.23 GB |
| `Exodi-dio/rea-mcp-launcher` actions artifacts (retention ~90 d) | round1–5 Ghidra reports, java-sweep, build reports | — |
| Codespace `silver-succotash-q9qvg765rwxfxv7j` (2 core / 8 GB / 32 GB, **currently Shutdown**) | REA MCP on :3000, `/workspaces/rea` checkout, providers (JDK 25, jadx 0.8.0, apktool 3.0.3, Ghidra 12.2, adb 34.0.5), essentials + full APK | — |

### 2.2 Local (phone) artifacts — read-only reference

| Path | What |
|---|---|
| `~/rea-upload/` (4.8 GB) | full vanilla APK parts `apk-part-00..04`, `apk-listing.txt` (43,247 entries with sizes), `manifest.json`, `essentials-manifest.json` |
| `~/rea-essentials/` (846 MB) | extracted `AndroidManifest.xml`, `resources.arsc`, `classes.dex` + `classes2..12.dex`, `lib/arm64-v8a/*` (22 `.so`), `assets/so.pack` (442.5 MB ZIP64-style zip, 78 entries with hashed names), `assets/cc.dat`, `info.txt` |
| `~/asphalt-experiment/research/` | all 9 GitHub artifacts downloaded + unzipped (raw Ghidra/text reports, see §6) |
| `~/rea-mcp-launcher/` | launcher repo (cleaned for attempt #7; old workflows/patches remain in git history `4823943` and earlier) |

### 2.3 APK anatomy (derived from `apk-listing.txt` and `~/rea-essentials`)

| Region | Size | Notes |
|---|---|---|
| `assets/tex` (8,759 files) | 874.5 MB | hashed 16-hex names |
| `assets/sk` (23 files) | 492.3 MB | large blobs (13–24 MB each) |
| `assets/mdc` (394) | 453.1 MB | ~1.2 MB each — model data containers |
| `assets/so.pack` (1) | 442.5 MB | ZIP containing 78 hashed-name entries; one entry alone is **353,429,687 B** (likely packed secondary libs / entitlements) |
| `assets/mde` (14,021) | 441.5 MB | 0.5–40 KB each — UI/layout templates |
| `assets/gin` (2,467) | 404.7 MB | game-info data blobs |
| `assets/main` (2,777) | 229.2 MB | main game data blobs |
| `assets/prb` (1,107) | 166.3 MB | ~55 KB each |
| `assets/lm` (1,079) | 317.8 MB | |
| `assets/tex_lowres` (10,728) | 6.3 MB | |
| `lib/arm64-v8a` (22 `.so`) | 343.6 MB | `libAsphalt9.so` is **343,606,264 B** (sha256 `398eb731…b850ae`); others: `libanzu.so`, `libapminsighta/b.so`, `libapplovin-native-crash-reporter.so`, `libbacktrace-native.so`, `libbuffer_pgl.so`, `libcrashlytics*.so`, `libdatastore_shared_counter.so`, `libfile_lock_pgl.so`, `libgenerator.so`, `libgpdeku.so`, `libnms.so`, `libpglarmor.so`, `libquack.so`, `libquickjs.so`, `libtapjoy.so`, `libtt_ugen_layout.so`, `libunitycoherencenative.so` |
| `classes.dex` + `classes2..12.dex` (12 files) | ~89 MB | Java layer (ads, Firebase, billing, `com.safedk`, Play Services, etc.) |
| `resources.arsc` | 3.6 MB | |
| `assets/template`, `iads`, `ad-viewer`, `js` | small | ad templates / JS SDKs (not game logic) |

Manifest facts (parsed from `AndroidManifest.xml`): `minSdkVersion 28`, `targetSdkVersion 36`, `compileSdkVersion 36`, `extractNativeLibs=true`, `appComponentFactory=androidx.core.app.CoreComponentFactory`, application class **`com.safedk.android.SafeDKApplication`** (SafeDK instrumentation layer). Package `com.gameloft.android.ANMP.GloftA9HM`. Ad/billing SDKs present in dex: ExploreStack, AppLovin MAX, Firebase/Installations, Crashlytics, Amazon PrivyPass, Deezer-style `com.google.android.play.deku` (`gpdeku`, `gpdeku_split_title`), `CheckLicense` and Play Billing. `pglarmor`, `gpdeku`, `libquack`, `libnms` etc. form the anti-tamper/licensing stack (Gameloft "pgl" tooling).

### 2.4 What the full APK list says about split/asset packaging

The APK has a **Play Asset Delivery** symbol set in libAsphalt9.so (`AssetPackManager_*`, `AssetPackDownloadState_*`, `AssetPackLocation_*`), and `so.pack` is a zip archive. Check whether asset packs are pre-extracted/embedded (the "antisplit" APK likely packs all asset packs into `assets/*` hashed files) — this matters because Google Play delivery would fail offline if anything requests `AssetPackManager_requestDownload`.

---

## 3. Game architecture (native core in `libAsphalt9.so`)

All addresses below are **Ghidra ram addresses** (image base `ram:00100000`, AArch64 LE). Conversion rules (established by the old patch specs and verified here):
- `file_offset = ghidra_address − 0x104000` (for code segment; all executable code)
- the rodata segment maps `file_offset = ghidra_address − 0x100000` (verified: `0x522e2ca − 0x100000 = 0x512e2ca` contains `Attempting to initialize the game in offline mode while still online.`)

ELF program headers: LOAD1 `off 0x0 va 0x0` (r-x), LOAD2 `off 0x6b4e080 va 0x6b52080` (rw), LOAD3 `off 0x10d29900 va 0x10d31900` (rw), LOAD4 `off 0x14794c60 va 0x147a0c60` (rw). The **code→file delta of `0x104000` used in old patches is therefore only correct for the part of the code segment they looked at** — see §5.2 for the caveat (old patches were byte-verified against the APK, so they landed correctly; new patches must re-verify with the same method).

The library is **not** IL2CPP/Unity: it is Gameloft's in-house **Jet engine** (C++), heavily stripped (no readable symbols except ~4,623 dynamic symbols; dynamic symbols include `JNI_OnLoad`, `GameActivity_onCreate`, `Java_com_gameloft_*`, `AssetPackManager_*`). Source paths leak through assert strings, e.g.:
- `D:\Gitlab\builds\Asphalt9\view_dev\HfpVP5vju_0\A2024_version\code\prj\vs2022_agde_googleplay\..\..\..\libs\Foxy\src\...`
- `...\libs\Foxy\src\mox\MockManager.cpp`
- `...\libs\Foxy-AuthenticationProviders\src\federation\JanusAuthorizationGateway.cpp`
- `...\libs\Foxy-Environments\src\common\ClientVersionStatusDecoder.cpp`
- `...\common\A9-business-logic\src\Logic\Calendar\OsirisEvent.cpp`
- `...\common\A9-business-logic\src\Logic\Social\SocialCache.cpp`
- `...\common\A9-business-logic\src\Logic\ServerDBDataFactory.cpp`
- `...\libs\JTL\...` (JTL = game template library; "String DB was deleted", `jtl/detail/optional/optional.inl`, `jtl/detail/string_db.h`)

### 3.1 High-level layers

| Layer | Evidence | Role |
|---|---|---|
| **JTL** (template/std lib) | assert paths, `string_db`, `optional`, `JsonReader` strings | engine support library |
| **A9-business-logic** | source paths above; hundreds of `*Request` strings; `gameDb`, `gamedbVer`, `gamedb_rev` | game rules, economy, events, progression (business logic) |
| **Foxy** (service framework) | `FoxyServiceManager`, `FoxyError`, `foxy.authorize`, `foxy.fed-op`, `/Foxy/ChatRoom/{}/GetUrls`, `foxy.request-mocked`, `_foxy_json_`, HTTP retry classes (`Http429ErrorRetryStrategy`) | HTTP JSON request/response layer to Gameloft back end; auth via "Foxy-AuthenticationProviders" / **JanusAuthorisationGateway**, token handling (`Token.cpp`, `AccessTokenExpiredRetryStrategy.cpp`), "Feather"/credential types (`WrongCredentialType`, `CredentialMismatch`) |
| **Foxy Mox / MockManager** | `MockManager.cpp`, `mocked-request`, `mock-request-helper`, clientMocksGameConfig | **built-in client-side mock service** for Foxy responses |
| **Gameplay server layer** | "Launch response carries no gameplay-server connection info", "Gameplay-server connection info carries no UDP port", "Failed to login to the gameplay server.", "Failed to connect to the gameplay server.", "Failed to connect togame-server, error = {}", "gs-server-login-key", `login.server-session-connect` | race launch handshake → UDP gameplay server (auth key, UDP port) |
| **Offline subsystems** | `/libs/OfflineDB/Offline Database`, Offline Quick Race, offline store, offline popups | developer-implemented offline paths, used on Switch/console builds & for the Options→Offline Mode toggle |
| **Platform glue (JPal)** | `Java_com_gameloft_jpal_JPal_OnConnectivityChanged`, `OnDoFrame`, `NativeUIAPI`, `ExtraSurfaceView`, `Java_com_gameloft_GLSocialLib_*`, `com.gameloft.adsmanager.*` | Android Java↔native bridge (connectivity callbacks come from Java `ConnectivityManager`/`CONNECTIVITY_ACTION` and the `android.net.conn.CONNECTIVITY_CHANGE` receiver in the manifest) |

### 3.2 Key strings & where they live

| String | Ghidra addr | Referencing function(s) |
|---|---|---|
| `Attempting to initialize the game in offline mode while still online.` | 0x0522e2ca | `FUN_093e9104` |
| `/libs/OfflineDB/Offline Database` | 0x0524fd5a | `FUN_098dc61c` |
| `Unable to read cached offline user state and game db.` | 0x051db23b | `FUN_093e9104` |
| `Failed to open user quick race(offline race) database stream` | 0x051c0d7c | `FUN_098dc61c` |
| `offline_store_cfg.json` | 0x05323e87 | `FUN_0994c380` |
| `OfflineMsgQueue` / `OfflineMsgQueue msg receiver thread` | 0x05298bfb, 0x0531a250 … | (thread) |
| `Successfully loaded user state` / `Failed to load user state, error = {}` | 0x05281f82 / 0x05274f91 | `FUN_0d4d8de8` |
| `Failed to login to the gameplay server.` | 0x051cc1a4 | `FUN_0a4def64`, `FUN_0a55d04c`, `FUN_0985cce8` |
| `Failed to connect to the gameplay server.` | 0x0532e551 | same |
| `offlinePurchasedAmounts` | 0x052997bb | `FUN_0d970ec0`, `0d8e53f0`, `0d94e6ac`, `0d8c63b0`, `0d92a1c4`, `0d8ad70c` … |
| `OptionsOfflineModeWindow redirection to {}` | 0x05289e1a | (UI window logic) |
| `PurchaseOfflineProductRequest` / `…Result` | 0x052058f7, 0x05282771 / 0x0525d216 | `FUN_06e62abc`, `FUN_0f08a84c` / `FUN_0f08abf8` |
| `/A24_GENERIC_POPUPS/A24_GENERIC_ONLINE_SYNCHRONIZING` | 0x0530acf2 | `FUN_089d6764` |
| `Internet not available.` | 0x0520b1d0 | `FUN_0a4e697c` (the alpha-03 gate), `0fc3a224`, `09858e2c` … |
| `No Internet connection available` | 0x051f1cbb | `FUN_06f83c94` |
| `Start race error.` | 0x051cc192 | `FUN_0985cce8` |
| `Launch response carries no gameplay-server connection info` | 0x052ff4b0 | `FUN_0a4e25f0`, `FUN_0a55f6b0` |
| `Gameplay-server connection info carries no UDP port` | 0x05265d28 | `FUN_0a4e3a10`, `FUN_0a560ac0` |
| `Failed to connect togame-server, error = {}` | 0x0522e4a5 | `FUN_09856fb4` |
| `Failed to de-serialize CareerStartRaceRequest, error = {}` / `Failed to encode CareerStartRaceResult, error = {}` | 0x052a6c92 / 0x0534d864 | `FUN_0eb64bfc` / `FUN_0eb66d00` |
| `… TutorialFinishRaceRequest/Result, ChangeMenuTutorialStateRequest, ChangeGameplayTutorialStateRequest` | 0x052318a8, 0x0528e7de, 0x052b3c43, 0x0533149d | `FUN_0efa60bc`, `FUN_0efa8f24`, `FUN_0efa6468`, `FUN_0efa6814` |
| `/business-logic/clientMocksGameConfig/` | 0x0524fc24 | `_INIT_2457` (0x093fdfc8), `_INIT_2633` (0x099a8c94) |
| `foxy.request-mocked` | 0x05357385 | `FUN_0be13ce4`, unknown 2nd site (0x0be14794) |
| `mock-request-helper` | 0x0528cf5d | `FUN_0be132ac` |
| `mocked-request` | 0x0521918c | unknown funcs (0x0be14274, 0x0be146b4) |
| `MockTournamentMatchCheat` (and 4 string hits) | 0x052bc485, 0x051c3bf1, 0x0529a16d | `FUN_0f1968a4`, `FUN_0f19d2b4`, `0x09e7c5bc`, `0x09e7cad4` |
| `debugMockClubPointsIncrement` | 0x052c02df | `FUN_0e8cce4c` |
| `Loading Store format is NOT handle here` | 0x051cf981 | `FUN_0abaa1d0` |
| `You are accessing an uninitialized optional!` | 0x052d0ef1 | many |
| `Online, Connecting, Busy, Offline, OfflineMode, Terminating` | 0x052800aa | `FUN_0a110888` |
| `Could not start the race, launchRoomHttpResponse did not succeed: error {}, reason …` | 0x051e8302 | `FUN_0a4def64` |
| `Business Launch Room failed` | 0x052afffc | `FUN_0a4def64` |
| `A database should include one and only one OfflineQuickRaceEventData: {} found` | 0x054… (strings) | quick-race DB loader |
| `Trackdef {} not found, server event definition and local do not coincide` | — | `FUN_0a4def64` |

Full request catalogue: the giant comma-separated string at ~`ram:052049ea` (13,205 chars) is the **complete list of Foxy/online request types** the client can send — hundreds of entries: `NotifyShutdownRequest`, `CareerStartRaceRequest`, `CareerFinishRaceRequest`, `CareerCancelRaceRequest`, `ClaimSatelliteRewardRequest`, `CompleteCareerSeasonCheatRequest`, `GainEventFlagCheatRequest`, `GainCareerFlagsCheatRequest`, `UnlockAllChaptersCheatRequest`, `UnlockAllSeasonsCheatRequest`, `BuyCarRequest`, `SetPreferredCarVisualRequest`, `Maintenance*Request` (fuel refill), `UnlockAssemblyStageRequest`, `UnlockUpgradeTierRequest`, `UpgradeCarStatLevelRequest`, `InstallUpgradeItemRequest`, `AcquireAndInstallUpgradeItemRequest`, `ConvertWildcardBlueprintsRequest`, `BuyGachaBoxRequest`, `ClaimMissionRewardRequest`, `TutorialFinishRaceRequest`, `ChangeMenuTutorialStateRequest`, `ChangeGameplayTutorialStateRequest`, `MultiplayerSeries*`, `CreateClubRequest`, `EditClubRequest`, `LeaveClubRequest`, `RequestJoinClubRequest`, `AcceptClubRequestRequest`, `ClubTour*`, `MiscellaneousSetUserNameRequest`, `SaveGameSettingsRequest`, `SaveAdsMinigameResultRequest`, `PerformCheatRequest`, `PurchaseOfflineProductRequest`, `ProcessPendingSeshat*TransactionRequest`, `ProcessOrphanTransactionsRequest`, `ClaimAdClientSideRewardsRequest`, `CurrencyPackValidatePurchaseRequest`, `TLETicketsCheatRequest`, `TLEvent*`, `UberSpecialEvent*`, `ChampionshipSpecialEvent*`, `SeasonPass*`, `Party*`, `SendTrackingEventsRequest`, `GetPlatformIdsRequest`, `BonusPass*`, `PiggyBank*`, `LegendFund*`, `Vault*`, `Activation*`, `Overclock*`, `Sponsorship*`, `CreateTransferCodeRequest`, `LinkAccount*`, `PostLoginSocialUpdateRequest`, `ListGameFriendsRequest`, `SendChatMessageRequest`, `Gauntlet*`, `VIPBlackMarket*`, `Tournament*`, `MockTournamentMatchCheatRequest`, `Endurance*`, `Roguelike*`, `TopUpClaimMilestonesRequest`, `Onboarding*`, `ChoiceRewardConfirmOptionRequest`, `AddPopupOfferToHotDealsRequest` … (see raw strings file for the full 13 KB list).

### 3.3 Known function map (from prior Ghidra rounds)

| Address | Role (as annotated by prior rounds; confidence) |
|---|---|
| `FUN_093e9104` | **Offline init / cached state loader**: checks service state via vtable `[param_2+800]+0x10` (0=Online? 1=Connecting/Busy?), logs "Attempting to initialize the game in offline mode while still online.", then if `param_2+0x5a0 == 0` loads user state + game db, decides via `param_2+0x498` accessors (`FUN_097f78xx`) and `FUN_0d2c9e44/0d2c8c70`, setting up offline DB; logs "Unable to read cached offline user state and game db." on failure. (`+0x5a0` = "fresh state" flag set by `FUN_093e38a4`.) Alpha-01 patched the branch at `ram:093e9140` (file 0x92e5140, `e0000034` → `17000014`, "bypass early return") |
| `FUN_07083c70` | **Startup route decision #1** (big init function): at `ram:070865b0` calls `FUN_09934620` (offline factory), else calls `thunk_FUN_09933f14` (online session). Two branches at `ram:07086574` (`68020034` cbz) and `ram:0708658c` (`a0010036` tbz) were NOPed in alpha-02 to force the offline factory path. Also calls `FUN_07088c10` at `ram:07086400`. |
| `FUN_07088c10` | **Startup route decision #2**: sets up service state (`(*[param_1+0x420]+0x38)`), loads `/business-logic/A9-business.claraproject/|/A9-business.gdb` from String DB into local `0x0a63f55c`; branch at `ram:070890c0` (file 0x6f850c0, `28010034` → `09000014`) was forced to the "offline factory setup" at 0x6f890e4; calls `FUN_09933d28` at `ram:07089058` and `FUN_09934620` at `ram:07089110`. |
| `FUN_09934620` | **Offline factory** setup (reads `param_1+0x150` accessors `098f68a8/098f6798/098f681c`, `param_1+0x910`, `[+0x208]+0x58` virtual call → `FUN_096deb38`). Called from `07083c70` (070865b0), `07088c10` (07089110), and from **unknown region 0708ee04** (inside a large routine at 0708e… where `param_1+0x420` is passed; window shows `add x0,sp,#0x4c0 … mov x0,x23; bl 0x09934620`). |
| `FUN_09933f14` | **Online session path** (the loading-screen demand): starts by `FUN_0a6361dc("Business",8)`, queries `(*[param_1[0x53]]+0x18)`; if false → builds offline config (`FUN_070b1b54`, `FUN_070b1d80`, `FUN_070b2a64`, `FUN_099353ec`); if true → `*(param_1+0x55)=1`, `FUN_0993dc60`, `FUN_0bde8690`, `FUN_06f20e28`, `FUN_09992948` (online session launch!). **No direct callers** — reached only via `thunk_FUN_09933f14` @ `ram:09933f10` (pointer at `0x05e19868` `0x3B1A6AC` and at `0x05599cac` fde table); thunk called from `FUN_07083c70` (`thunk_FUN_09933f14(*(param_1+0x420))` in the else branch of the `FUN_09934620` call). |
| `FUN_09933d28` | **State load / caller**: called from `FUN_07088c10` (0x07089058) and from unknown region `0708ed4c` (window: `add x0,sp,#0x4c0; bl 0x09933d28`). Calls `FUN_093e38a4` (0x09933d64) — the "fresh state setter" that does `*(param_1+0x5a0)=1` and stores three pointers at `+0x588/+0x590/+0x598`. |
| `FUN_093e38a4` | **Fresh-state setter** (`+0x5a0 = 1`). Called only from `09933d28`. |
| `FUN_070b1b54` | **Failure-path callee / offline config copy** (copies a struct with flag at `+0x86`, sub-flag `+0x85`, refcounted ptr at `+0`), 19 callers, all in 0708*/0993* init area. |
| `FUN_089d6764` | **"Online synchronizing" screen constructor** (`/A24_GENERIC_POPUPS/A24_GENERIC_ONLINE_SYNCHRONIZING`, calls `FUN_0810a514` with `PTR_PTR_12da2ec0`, 7, template path); has a `FUN_089d7760` sub-init and re-emits if `[param_1+0x204] != vtable[0x38]` result. |
| `FUN_098dc61c` | **OfflineDB quick-race database** open: `FUN_0a6df034(&local_1b0, "/libs/OfflineDB/Offline Database")`, `FUN_0a6e48e0(&local_250,&local_1b0)`, `FUN_0b50aa5c(&local_250,&local_450)`; logs success/failure. Called from `097f7840`-style state loader path. |
| `FUN_0994c380` | **Offline store config loader**: reads `offline_store_cfg.json` (`ram:05323e87`), logs missing/bad types `[offline_store][prices][price][price|currency]`; `FUN_103a3d20` uses `offline_item_id`. |
| `FUN_09858e2c`, `FUN_09855ac0`, `FUN_09854a94`, `FUN_09856fb4`, `FUN_09827228` | **"Internet not available." / connection error** UI/flow family (top-level popups). |
| `FUN_0fc3a224` | **Network-state switchboard** (case 8 = "Internet not available."). Called from `0fc46d3c` with `param_2+0x10c` state checks. |
| `FUN_0f5f92c4` | JNI **`Java_com_gameloft_jpal_JPal_OnConnectivityChanged`**: builds 0x38-byte event with flag bytes (isConnected, isWifi, isMetered) and queues onto `[param_3+0xa0]` vtable slot +0x10. |
| `FUN_0a4e697c` | **Connectivity gate**: calls `(*[*(param_2+0x28)+0xa8]+0x18)()`; if false builds "Internet not available." result (flag byte at result+0x10=1). Alpha-03 NOPed the `tbz w0,#0,0x0a4e69bc` at 0x0a4e69b0 (file 0xa3e29b0) so the gate always reports available. |
| `FUN_0a4def64` | **Race launch / "Business Start Race"** orchestrator (the "Path A/B" function): calls `FUN_0a0876cc` (decision input), then either `FUN_0a4ed01c` (Path-A serverless request builder) or `FUN_0a4e25f0` (launch-response handler); failure path builds `FUN_0a4ecf20` and completes via `FUN_0a4ec8f0`; strings: "Business Start Race failed", "Failed to login to the gameplay server.", "Could not start the race, launchRoomHttpResponse did not succeed…", "Business Launch Room failed", "Trackdef {} not found…". |
| `FUN_0a4e25f0` | **Launch response handler**: validates gameplay-server connection info; "Launch response carries no gameplay-server connection info". |
| `FUN_0a4e3a10` / `FUN_0a560ac0` | UDP-port validation ("Gameplay-server connection info carries no UDP port"). |
| `FUN_0a4ec8f0` / `FUN_0a4ecf20` | Completion handler (both paths) / failure completion builder. |
| `FUN_0a4ed01c` | Path-A (serverless) request builder — takes request string `0x051e8302` ("Could not start the race, launchRoomHttpResponse…"). |
| `FUN_0a0876cc` | Decision-input call preceding the Path A/B branch. |
| `FUN_0a4ed120` | Iterates a container and dispatches 3 callbacks by index (`local_98==0/1/2`). |
| `FUN_099fecf8` | Struct-copy ctor with many conditional optional fields. |
| `FUN_0be13ce4` | **Foxy `request-mocked` dispatcher**: if `param_2[0x50]` (mock enabled) → mutex lock, `FUN_0be13b2c(param_2, param_5)` mock lookup; on hit uses global `DAT_14a92468` ("foxy.request-mocked"), builds a response, calls mock handler's vtable; global flag `DAT_14a92450` selects variant. |
| `FUN_0be13b2c` | **Mock lookup** (hash table get: `[param_1+0x50]` enabled, map at `+0x28`, count at `+0x30`); returns mock entry or 0. |
| `FUN_0be132ac` | "mock-request-helper". |
| `_INIT_2457` / `_INIT_2633` | Static ctor registering `/business-logic/clientMocksGameConfig/` config entries in String DB (globals `DAT_14a21ef8`, `DAT_14a3d048`), plus many `DAT_14a21xxx` config slots in `_INIT_2457`. |
| `FUN_06e62abc` | Request-name/type registry init (references all request strings). |
| `FUN_0eb64bfc/0eb66d00/0eb64fa4/0eb674bc`, `FUN_0efa60bc/0efa8f24/0efa6468/0efa6814` | Career / Tutorial request-result (de)serializers. |
| `FUN_0d4d8de8` | User-state load ("Successfully loaded user state" / "Failed to load user state"). |
| `FUN_0d2ca3c4`, `FUN_0d2c9e44`, `FUN_0d2c8c70` | Offline state/gamedb setup chain (targets in round 1). |
| `FUN_0d970ec0`, `0d8e53f0`, `0d94e6ac`, `0d8c63b0`, `0d92a1c4`, `0d8ad70c`, `0d8ad040`, `0d8ad34c`, `0d8ac71c`, `0d8acd34`, `0d8aca28`, `0d906cf4` | `offlinePurchasedAmounts` consumers (offline store purchase ledger, 12 functions). |
| `FUN_06f83c94` | "No Internet connection available" popup producer. |
| `FUN_0a110888` | Service-state enum names ("Online, Connecting, Busy, Offline, OfflineMode, Terminating") — global `DAT_14a52fd8` is the enum string object, referenced from `FUN_09dc90fc` (store at `+0x638`) and `FUN_0a110888`. |
| `FUN_0708ee04` / `FUN_0708ed4c` | **Unknown-function call sites** (inside large routine ~0x0708e…): call `FUN_09934620` / `FUN_09933d28` from a code path Ghidra did not create a function for (the routine's entry is at ≤0708e...; needs full range disassembly — round 6 was supposed to do this but its script failed to compile, see §6.1). |
| `FUN_0bdeeb28`, `FUN_06f43118`, `FUN_07585714` | Callers of the mock dispatcher (`0be13ce4`) — Foxy request pipeline entry points. |
| `FUN_0abaa1d0` | "Loading Store format is NOT handle here". |
| `FUN_06dbb5d4` / `FUN_06e03b14` | `login.server-session-connect` / `gs-server-login-key` handlers (gameplay-server login). |

JTGreDB/global data constants of interest: `DAT_14a92450`, `DAT_14a92468` (MockManager globals), `DAT_14a52fd8` (service-state enum object), `DAT_148bb9e0` (String DB singleton), `DAT_14a21b40..`, `DAT_14a21ef8` / `DAT_14a3d048` (clientMocksGameConfig config ids).

### 3.4 Initialization flow as reconstructed (derived from rounds 1–5)

```
engine boot
 └─ FUN_07083c70 (route #1)  ──(forced in alpha-02)──►  FUN_09934620  (offline factory)
      │ else                                           └─ builds offline session/config
      └─ thunk_FUN_09933f14 (online session)  ── starts online business session
                                                       ├─ FUN_0a6361dc("Business",8) etc.
                                                       └─ FUN_09992948  (online session launch)

FUN_07083c70 ─► FUN_07088c10 (route #2)
                 ├─ loads String DB entries: /business-logic/A9-business.claraproject/|/A9-business.gdb
                 ├─ FUN_0a63f55c(...) → offline/online decision
                 ├─ FUN_09933d28 → FUN_093e38a4 (fresh-state: +0x5a0 = 1)
                 └─ FUN_09934620 (offline factory)

FUN_093e9104 (offline init, called from somewhere in online/offline boot)
   ├─ service-state vtable [+800]+0x10 → if state ∈ {0,1} ("online"?) logs "Attempting to initialize the game in offline mode while still online."
   ├─ if [+0x5a0] != 0  → loads cached user state + game DB (FUN_097f78xx accessors)
   └─ → FUN_0d2c9e44 / 0d2c8c70 / 0d2ca3c4 → OfflineDB (FUN_098dc61c → /libs/OfflineDB/Offline Database)
```

**Race launch flow** (`FUN_0a4def64`, identical shape in `FUN_0a55d04c`):
1. `FUN_0a0876cc` decision input → branch
2. Either `FUN_0a4ed01c` (Path A serverless: request string "Could not start the race, launchRoomHttpResponse did not succeed…") or `FUN_0a4e25f0` (launch response handler) — response must contain gameplay-server connection info + UDP port (`FUN_0a4e3a10/0a560ac0`) else "Gameplay-server connection info carries no UDP port"
3. completion `FUN_0a4ec8f0`, failure `FUN_0a4ecf20` ("Business Start Race failed", "Failed to login to the gameplay server.")
4. gameplay-server login: `login.server-session-connect` + `gs-server-login-key` → "Failed to connect togame-server, error = {}".

---

## 4. Prior attempts — exact record

### 4.1 Patch sets (all in `libAsphalt9.so`, in-place binary patches)

| Patch | File offset | Ghidra | Original hex | Replacement | Intent |
|---|---|---|---|---|---|
| alpha-01/02/03 #1 | 0x092e5140 | 0x093e9140 | `e0000034` (cbz) | `17000014` (b) | bypass `FUN_093e9104` service-state early return |
| #2 | 0x6f850c0 | 0x070890c0 | `28010034` | `09000014` | `FUN_07088c10`: unconditional branch to offline factory setup (0x6f890e4) |
| #3 | 0x6f82574 | 0x07086574 | `68020034` | `1f2003d5` (nop) | `FUN_07083c70`: NOP cbz diverting to online path |
| #4 | 0x6f8258c | 0x0708658c | `a0010036` | `1f2003d5` (nop) | `FUN_07083c70`: NOP tbz diverting to online path |
| alpha-03 #5 | 0x0a3e29b0 | 0x0a4e69b0 | `60000036` | `1f2003d5` (nop) | `FUN_0a4e697c`: connectivity gate — tbz w0 (vtable result) so "Internet not available." branch never taken |

Byte-verification done 2026-12-21 (5/5 match). **Re-verified in this research** against `~/rea-essentials/lib/arm64-v8a/libAsphalt9.so`: all five original byte sequences match at the stated file offsets (MATCH×5), so the offsets and the `ghidra = file + 0x104000` mapping are internally consistent.

### 4.2 Builds & device-test outcomes (from commit messages, patch descriptions, workflow comments)

| Build | Spec | Result |
|---|---|---|
| **ALU Offline Baseline 01** (`offline-build.yml` run 50914746538, sha256 `32c098fd…f6fc9`; APK signed v3-only?) | alpha02 (4 patches) | Device test: **prerace reached offline, then "CONNECTION ERROR — NO INTERNET CONNECTION AVAILABLE"** (per alpha-03 description). apksigner output in artifact `build1-17485319528`: "Verified using v1: false / v2: false / v3: true", cert `CN=ALU Offline Experiment` |
| **ALU Offline Alpha 03** (run 50918708042, sha256 `8b40037f…b73fa5`) | alpha03 (5 patches) | Not runtime-validated; no device log was captured (logcat-capture.sh existed but no evidence of a run). Blocked by "design deadlock": after the connectivity gate was neutralized, the launch chain still demanded gameplay-server connection info → rounds 4–6 were spin-ups of further static analysis, which never produced alpha-04. |

Build pipeline details worth keeping: `offline-build.yml` — assemble slices (SHA-256 verified) → download Google build-tools r35 → persistent keystore from `alu-builds` release (`alu-signing.keystore`, RSA-2048, `CN=ALU Offline Experiment`, storepass `alu-alpha`) → `patch_apk_inplace.py` (parses ZIP64 EOCD, patches stored entries in place, recomputes CRC in local header / data descriptor / central directory; **does not update the v2/v3 APK signing block**) → `zipalign -f 4` (falls back if ZIP64 fails) → `apksigner` v1+v2+v3 → split into 1.9 GB chunks → upload.

**Critical observation:** the alpha-03 delivery manifest (`alu-offline-alpha-03.parts.json`) lists part-002 hash identical to baseline-01's part-002 (`76e151b9…f27a1`) because the binary change for patch #5 lies in part-001; the signed build itself was 4,235,303,627 B (source 4,234,910,413 + signing block).

---

## 5. Environment / tooling state

### 5.1 GitHub / Codespace

- Codespace `silver-succotash-q9qvg765rwxfxv7j` (repo `Exodi-dio/rea-mcp-launcher`) — **Shutdown** as of 2026-12-23T22:07Z. 2 cores / 8 GB RAM / 32 GB disk. Free tier 120 core-hours/month.
- REA MCP endpoint: `https://silver-succotash-q9qvg765rwxfxv7j-3000.app.github.dev/mcp` (public, no OAuth; port 3000; `rea 7.0.0`). OpenCode config `~/.config/opencode/opencode.jsonc` has it as remote MCP `rea` (disabled=false). After a restart the session may need `/reload`.
- Providers installed in Codespace: JDK 25.0.5.1 (Temurin), jadx-headless-mcp 0.8.0, Apktool 3.0.3, Ghidra 12.2 PUBLIC, adb 34.0.5. Marker `/workspaces/.rea-providers-v2.done`.
- Secrets: `~/.config/rea/github-oauth-token` (40-char `gho_…` OAuth token, scope codespace+repo, used for API + tunnels), `~/.config/gh/hosts.yml` (`ghp_…` PAT, does **not** work for tunnel API but fine for REST/GitHub API).
- `.devcontainer/devcontainer.json` `postStartCommand` currently runs `git pull; fetch-vanilla-apk.sh; scripts/extract-with-python.sh (deleted!); rea-mcp-launcher.sh serve` — **stale**: it references the deleted extraction scripts and would re-download the 4.23 GB APK on every start (guard file `/workspaces/.vanilla-apk-verified`). This needs fixing for the new attempt (it was left as-is by the cleanup).
- Launcher repo git history retains everything removed: `git log --all`, e.g. commit `4823943` is the last pre-cleanup state (all workflows, patches, `scripts/ghidra/*`, `patch_apk_inplace.py`, `verify-patch-bytes.mjs`, `split_file.py`, `offline-build.yml`, `logcat-capture.sh`).

### 5.2 Local-only materials for quick verification (no heavy compute)

- `~/rea-essentials/lib/arm64-v8a/libAsphalt9.so` = same SHA-256 as analyzed (`398eb731…`), so any new byte offsets can be checked locally with a small script (read 4 bytes at offset) before a cloud build.
- `~/rea-essentials/*.dex`, `AndroidManifest.xml`, `resources.arsc`, `assets/so.pack` available for light grep/parse.
- `~/asphalt-experiment/research/` holds raw reports: round1 `offline-analysis.txt` (1.32 MB, 14 targeted decompilations), round2 `round2-analysis.txt` (632 KB, 5 targets: `OnConnectivityChanged`, `FUN_0fc3a224`, `FUN_093e38a4`, `FUN_089d6764`, `FUN_098dc61c`), round3 `round3-analysis.txt` (719 KB, 9 targets: `_INIT_2457`, `_INIT_2633`, `FUN_0be13ce4`, `0be14794`, `0a4e25f0`, `0a4ed01c`, `0a0876cc`, `0a4ec8f0`, `0a4ecf20`), round4 `round4-analysis.txt` (513 KB, xref campaign), round5 `round5-analysis.txt` (82 KB, xref hunt), round6 `headless.log` only (script compile failed — see §6.1), java-sweep `java-sweep-report.txt` (48 KB), build reports.

---

## 6. What the prior analysis got right and where it stopped

1. **Round 6 (range disassembly) produced no data.** `Round6Disasm.java` failed to compile: `error: unreported exception ghidra.program.model.mem.MemoryAccessException` at `byte[] bytes = ins.getBytes();` (line 108). The workflow exited 0 but the artifact only contains `headless.log`. **The instruction-level bytes of the routing/server-connection regions were never captured** — alpha-04 could never have exact `expected_bytes`. (Fix is trivial: wrap or `throws`.)
2. **Rounds 4–5 gave a partial picture of the launch chain**: the online session function `FUN_09933f14` has **no direct callers** (called via thunk `09933f10` from `07083c70`), the offline factory `FUN_09934620` is called from three sites (two known, one in unknown region `0708ee04`), and state-load `FUN_09933d28` from two (one known, one at `0708ed4c`). Those unknown regions belong to a function Ghidra didn't define — the full routine's decompilation is needed.
3. **The static maps are rich but the dynamic picture is empty.** Nobody ran the game with a network capture or logcat (the "ALU State Capture" VPN app was built but no capture output exists in the repo/artifacts). We do **not** know which requests the client makes first, what the offline-mode toggle sends, what URLs it uses, or what the launch response must contain.
4. **External prior art (public web, 2026-12)** shows the target is achievable — and how:
   - Official Gameloft FAQ: *"You need an Internet connection the first time you log into the game. You can switch between offline and online from the Game Settings menu anytime after that. While offline, you can access the Game Settings menu, Split-Screen, and Quick Race game modes."* (the in-game Options→Offline Mode switch is the intended path; Quick Race/Split Screen are the only content).
   - Switch-era offline saves (gbatemp / rutracker threads): offline requires `config.bin`, `gamedb.bin`, `user_state.bin` in the save dir, then choose "Offline Mode" on the connection-error screen → Quick Race. Offline career runs on "QuickRace Career" flags. (Android equivalent = app files dir, e.g. `local_profile`, `gamedb`, `user_state`.)
   - Telegram KTOPlay (2026-12-10/12) "offline mods": several community mods exist — (a) SeaSon's private server + optional offline (first launch MUST be with internet; afterwards Quick Race works offline, external tuning not saved, everything else locked); (b) noob31 "fully offline, server inside the game, uses same package name as Google Play, has protection, don't modify the apk, only local_profile/settings"; features: Career, Settings, 368 cars, bots, local network, arena, nickname change, Quick Race via tutorial button; (c) Windows-only lighty port (tracks/cars, fully offline). `agmod.org` v47.1.0a "Mod+offline": Quick Race only, all cars unlocked, local_profile at `.../files/local_profile`, arm64 only, ad/play/settings nuances.
   - **MC5 Bridge (github JamesCrumble/modern-combat-5-bridge)** — same publisher (Gameloft), same era: an app that patches your APKs on-phone, embeds a **Python reimplementation of Gameloft's online services** (Gaia account, AH gameplay server, shop, economy, events, chapters) inside the game, forces all Gameloft hosts to `127.0.0.1` via `wrap.sh` + `libmc5net.so`, disables cert verification (`TLS_NOVERIFY`). Docs: `documentation/protocol.md` describes services, protocol and UDP combat. This is the strongest public template for an architecture that could work for ALU.
   - Google Play (2025-era "Offline mod" threads) confirms simply running the real game in airplane mode after toggling offline (on console) reaches Quick Race only.

---

## 7. Working hypothesis for attempt #7 (for discussion — not yet decided)

Given the evidence, the realistic target is **two-tier**:

- **Tier 1 — "Offline Quick Race" (matching the game's own offline mode):** make the client boot into its own offline branch without any network: force the offline factory path (existing patch set), provide the cached state the offline branch expects (user state + game db + quick-race DB, i.e. `config.bin`-equivalents — possibly shipped seed files or generated locally), neutralize the connectivity gate, and allow the offline-mode toggle/UI path. This is what the Switch offline saves do by data alone, and what SeaSon/noob31 do on Android.
- **Tier 2 — "Offline serverless career/economy":** the much larger work — either (a) activate the built-in **Foxy MockManager** (client-side mocked responses: `/business-logic/clientMocksGameConfig/` config + mock definitions for the request catalogue), or (b) **redirect Foxy HTTP + gameplay UDP to a local reimplementation** (the MC5-bridge pattern: hosts→127.0.0.1, trust own CA/no-verify, implement the subset of `*Request/Result` messages needed by menus/races). Gameplay races would need a UDP gameplay server or a serverless race path (Path-A in `FUN_0a4def64` hints at a no-server race start that is built in but refused when connection info is missing).

Immediate unknowns that must be resolved before choosing between Tier-1 data-seeding vs. Tier-2 server emulation:
1. Where the game expects `user_state`, `gamedb`, `config`, quick-race DB on Android (paths — derive from `FUN_098dc61c` and the string `/libs/OfflineDB/Offline Database`, plus storage strings like `\LocalState\`), and whether the offline branch **creates** a fresh state when none exists or **fails** ("Unable to read cached offline user state and game db.").
2. What the real client sends/gets on first launch (capture with the existing ALU State Capture VPN app — needs a device run; or static URL strings).
3. Whether `MockManager` can be enabled by a config flag/data file alone (so mock responses for the request catalogue could be supplied as data, no code patch).
4. What exactly "CONNECTION ERROR — NO INTERNET CONNECTION AVAILABLE" means at the UI flow level (which request/failure triggered it) — alpha-03 patched only one of the `"Internet not available."` consumers; there are 9+ references (`0a4e697c`, `0fc3a224`, `09858e2c`, `09855ac0`, `09854a94`, `09827228`, `06f83c94` "No Internet connection available", `0a564014`, `09853e80`).
5. Whether the asset packs in `so.pack` / hashed `assets/*` are all already on disk (the "antisplit" build appears to embed them) — asset downloads must not be triggered offline.

---

## 8. Source index (raw artifacts in `research/`)

| File | Size | Content |
|---|---|---|
| `native-17466556517/native/offline-analysis.txt` | 1.32 MB | Ghidra round 1: explicit/offline-variant string scans, caller trees, 14 full decompilations (`07083c70`, `07088c10`, `09934620`, `093e9104`, `09933f14`, `09933d28`, `070809b4`, `093e7b8c`, `0d2ca3c4`, `0d2c9e44`, `0d4d8de8`, `0a4def64`, `0a55d04c`, `0985cce8`) |
| `native-17466556517/native/libAsphalt9.strings.txt` | 5.5 MB | all ASCII strings (n≥4) in libAsphalt9.so |
| `native-17466556517/native/libAsphalt9.dynamic-symbols.txt` | 760 KB | 4,623 dynamic symbols (nm -D -C) |
| `round2-17497982453/native/round2-analysis.txt` | 632 KB | probe strings + 5 targets (`0f5f92c4`, `0fc3a224`, `093e38a4`, `089d6764`, `098dc61c`) |
| `round3-17497647486/native/round3-analysis.txt` | 719 KB | probe strings + 9 targets (mock + launch chain) |
| `round4-17509501990/native/round4-analysis.txt` | 513 KB | xref campaign: caller enumeration depth 3, MockManager globals, 4 targets (`070b1b54`, `0be13b2c`, `0a4ed120`, `099fecf8`) |
| `round5-17542551805/native/round5-analysis.txt` | 82 KB | all-reference hunt for `09933f14`/`09934620`/`09933d28` + disassembly windows `0708ee04`, `0708ed4c` |
| `round6-17544433353/native/headless.log` | 9 KB | round 6 failure log (compile error in `Round6Disasm.java`) |
| `java-sweep-17504609574/java-sweep-report.txt` | 48 KB | Java-layer string sweep (dex/arsc) — findings: `AssetPackManager` in classes3.dex, `gpdeku`/`gpdeku_split_title` in resources.arsc, `com.google.android.play.deku`, `com.explorestack`, no `CHECK_LICENSE`/`OfflineMode` in dex — the offline logic is all native |
| `java-sweep-17504609574/asset-inventory.txt` | 2.6 MB | full `unzip -l` listing (43,247 entries) |
| `build1-17485319528/*`, `build2-17489018085/*` | small | baseline-01 / alpha-03 patch-report, sha256, apksigner-verify, parts manifests |
| `raw/*.zip` | 8.8 MB | original artifact zips |

### Hash ledger

- Source APK: `50d684fe5a757a89cf493b9453bc7db10eece53fa31467f04da6659d7d2d1374` (4,234,910,413 B)
- `libAsphalt9.so` (arm64-v8a): `398eb73163fa8a2e6ff545f03ce0fb25ca58fb665303655a76d825bc37b850ae` (343,606,264 B)
- `essentials.tar`: `3734470714fcb9b862b5c9286a927c245851408de203f3d62bead6cfbc3381c4` (885,340,160 B)
- Baseline-01 signed APK: `32c098fd052098d18dd6fc3fd7715766775bbd8a8dbcf4b00bfb5629358f6fc9` (4,235,303,627 B)
- Alpha-03 signed APK: `8b40037fc9155b286620d2b8ec95f55d381047a05d3ebd886fe0b3cdbdb73fa5` (4,235,303,627 B)
- Signing cert SHA-256: `1f6ed9009e3d9723b28ca7139a850bf97d73fc845ec9eb8a454e95aa3dd0c849` (`CN=ALU Offline Experiment`, RSA 2048)

---

## 9. External references (public web, gathered 2026-12-24)

- Gameloft Help Center FAQ "Does Asphalt Legends require an Internet connection?" — first login online required; afterwards Game Settings menu can switch offline/online; offline allows Game Settings, Split-Screen, Quick Race. `gameloft.helpshift.com/hc/en/15-asphalt-legends-unite/faq/4021-…`
- Wikipedia "Asphalt Legends" — engine: Jet Engine; Bullet physics; 2024 Unite expansion (cross-play/cross-save, new UI); 2025 retitle back to Asphalt Legends; 2026 Switch 2 update.
- gbatemp thread "Asphalt 9 - Legends (Requires ACTIVE Internet…)" pages 5–7 — Switch offline saves (`config.bin`, `gamedb.bin`, `user_state.bin`), offline-mode button on connection error screen, Quick Race mode, XaView offline saves; error `2-0-6-1` when save mismatch.
- rutracker "Asphalt 9 Legends + offline save" — same save-file method (3 files in save folder).
- platnmods "Asphalt Legends Unite Ver. 1.2.1 MOD APK | Offline" — historic offline mod (must stay offline).
- agmod.org "v47.1.0a (MOD+offline)" — offline Quick Race only, all cars unlocked, `local_profile` persistence path `.../files/local_profile`.
- list.tg KTOPlay channel (2026-12-10/12) — SeaSon private-server+offline mod (First launch MUST be online; offline after: Quick Race only, external tuning not saved), noob31 fully offline mod (in-game server, career, 368 cars, bots, LAN, arm64 only, "there is protection — don't modify the apk, only local_profile and settings"), lighty Windows port.
- github `JamesCrumble/modern-combat-5-bridge` — Gameloft MC5: on-phone APK patcher + embedded Python reimplementation of Gameloft online services (Gaia account, AH gameplay server, shop, economy), hosts→127.0.0.1 via `wrap.sh` + `libmc5net.so`, TLS no-verify; `documentation/protocol.md`.
- gameguardian.net / platinmods — libAsphalt9.so is custom engine (not IL2CPP/UE4); server handshake sends nonce, client encrypts `access_token` with nonce; offsets are keyed/encrypted (NoFear) → expect integrity/anti-tamper logic inside the same lib (`pglarmor`, `gpdeku`, `so.pack`).

---

*End of dossier. Built from on-disk artifacts only; no device run was performed during this research.*
