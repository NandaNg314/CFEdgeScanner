<div align="center">

# CFEdgeScanner

**Lightweight Cloudflare edge node pre-screener for Android**
Native Kotlin App · Cloudflare Worker Ingest Queue

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/Android-8.0%2B-3DDC84?logo=android&logoColor=white)
![Worker](https://img.shields.io/badge/Queue-Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white)

**English** | [简体中文](README.zh-CN.md)

<p align="center">
  <img src="docs/screenshots/en-main.png" alt="CFEdgeScanner Android UI (English)" width="300" />
</p>

</div>

## Download (v1.3.5)

| Artifact | Description |
|---|---|
| `CFEdgeScanner-oss-v1.3.5.apk` | Native Android app (~2.2 MB, Android 8.0+, generic open-source defaults) |
| `SHA256SUMS.txt` | SHA-256 checksum for the release APK |

Grab the latest release from [GitHub Releases](https://github.com/NandaNg314/CFEdgeScanner/releases/latest).

## Architecture

```text
+-----------------------------------------------------------------------+
|  Android Client (CFEdgeScanner — oss / personal flavors)              |
|                                                                       |
|  1. Preset Regions (SG/HK/JP/US/KR/TW/PH/VN/TR/EU/Global) or Custom   |
|  2. RIPEstat (primary) + HackerTarget (fallback, 7d SQLite cache)     |
|  3. IpFilter (excludes non-public, 15 CF CIDRs, 25 public DNS IPs)    |
|  4. Cross-/24 Shuffled Sampler + 30d SQLite Cooldown + Checkpoints    |
|  5. Zero-Speed-Test Probes: TCP -> TLS/HTTP (+ optional RFC 6455 WS)  |
|  6. Real-Time Exit Check: Direct TLS to my.ippure.com/v1/info         |
|     (System CA + HostnameVerifier, blocks self-exit false positives)  |
+-----------------------------------+-----------------------------------+
                                    | HTTPS POST /ingest (Bearer Token)
                                    | (500-item batch, #cc=XX tags)
                                    v
+-----------------------------------------------------------------------+
|  Cloudflare Worker Ingest Queue (worker/)                             |
|  POST /ingest (Bearer auth)  |  GET /status (Bearer auth)             |
|  Writes only MOBILE_QUEUE.txt & MOBILE_QUEUE_META.json                |
+-----------------------------------+-----------------------------------+
                                    | CF KV REST API (read + diff clear)
                                    v
+-----------------------------------------------------------------------+
|  Downstream Consumer (consumer/)                                      |
|  Race-safe pull -> writes isolated mobile_candidates.txt              |
|  Never touches manually maintained extra.txt                          |
+-----------------------------------------------------------------------+
```

## Key Features

- **What's New in v1.3.5**:
  - **Added `VN` (Vietnam) Preset & Worker Bucket**: Curated verified Vietnam local IDC/commercial ASNs (`AS152992`, `AS150895`, `AS45896`, `AS131429`), residential exploration ASNs (`AS18403`, `AS45899`, `AS7552`, `AS24086`), and active `/24` seeds; Worker `/pool-context` adds the `VN` bucket.
  - **Multi-Region Selection**: Combine any subset of the 10 standard regions (e.g., `SG+JP+VN`) with round-robin balancing across seeds, feeds, neighbors, and ASNs; `Global` and `Custom` remain mutually exclusive.
  - **Quick Toggle to Disable Region-Exit Filtering**: Added a synced home-screen toggle right under region chips (linked with Settings) so users can turn off strict region filtering when they want to keep clean cross-country hits and allow deep-diving them.
- **v1.3.4 Highlights**:
  - **Virtualized Home List (`ConcatAdapter`)**: Replaces `NestedScrollView` + `wrap_content` `RecyclerView` with a single truly-virtualized `RecyclerView`, eliminating `onMeasure` ANR stalls when hundreds of hits are loaded.
  - **500 ms Hit-Stream Coalescing & In-Memory Caches**: Eliminates per-hit full-table SQLite reads during high-concurrency scans, caches pool context in memory, and skips redundant UI re-sorting.
  - **Manual Appearance Toggle (System / Light / Dark)**: Pairs native `values-night` dark styling with an in-app toggle and disables OEM force-dark re-inversion (`forceDarkAllowed=false`).
- **v1.3.3 Highlights**:
  - **Added `PH` (Philippines), `TR` (Turkey), and `Global` Multi-Region Presets**: Curated PH/TR IDC & residential ISP ASNs plus a country-balanced round-robin `Global` scanner that prevents US/EU dominance while surfacing rare/low-price regions.
  - **Daily `hoooou` JSON Feeds (`tr.json` / `res.json` / `apac.json`) & Auto-Relaxed Far-Region TLS Cap**: Parses JSON proxy feeds natively (excluding sensitive codes like `KP`) and automatically relaxes the default `1200 ms` TLS cap to `1800 ms` for `TR`/`EU`/`GLOBAL` while honoring explicit user overrides.
- **v1.3.2 Highlights**:
  - **Stricter Clean Upload Threshold (`R≤30` Default, Configurable)**: Tightened default clean upload cap from `R≤60` to `R≤30` (green clean tier only), customizable (`0–100`) in Settings or via JSON import (`maxUploadRisk`).
  - **Strict Target-Region Exit Filter & Safe Deep-Dive**: Enabled by default (`strictRegionMatch`), drops cross-country exit hits (e.g., `MY`/`US` routed via `colo=SIN`) before saving, early-stop counting, or `/24` deep-dive expansion; removes cross-country `AS149440` from the `SG` preset.
  - **Auto-Prune Stale Hits on New Scan**: Starting a fresh scan automatically clears previously synced, self-exit, and CF-blocked rows while preserving valid unuploaded hits.
- **v1.3.1 Highlights**:
  - **IPv6 `/64` & Mother-Host `/48` Purity Prefix Cache**: Reuses `proxycheck.io/v2` scoring across randomized IPv6 suffixes sharing the same `/64` exit subnet or same `(ingress /24, exit /48)` mother-host pool (~80% fewer quota calls).
  - **Optional Encrypted `proxyCheckKey` Support**: Store a free `proxycheck.io` API key strictly in `EncryptedSharedPreferences` (Settings UI or JSON import `proxyCheckKey`) to raise daily IPv6 purity quota from ~100 to 1,000 queries/day. Also supports `onlyCleanUpload` in JSON import and fixes Android 14+ `RECEIVER_EXPORTED` battery broadcast registration.
  - **Region-Isolated Pool Seeds (`pool_cidrs_by_region`)**: `GET /pool-context` now buckets active `/24` seeds by region (`SG`/`HK`/`JP`/`US`/`KR`/`TW`/`EU`) so regional scans never pull unrelated countries' `/24` ranges, and untagged `ANY` public feeds are only used as a small fallback when regional feeds are sparse (`< 40`).
- **v1.3.0 Highlights**:
  - **Smart `/24` Hot-Subnet Discovery & Alive-Only Multi-Port Probing**: Eliminates ~15,000 wasted dead-IP alternate-port timeouts by probing `:8443` / `:2053` / `:2083` **only** on alive `:443` hosts. Replaces the broken hard cap with a dedicated `/24` deep-dive budget: `GENTLE` probes `+12` randomized neighbors on first hit; `NORMAL` probes `+48` on first hit and sweeps the remaining full `/24` on a 2nd distinct hit IP. Targets boutique high-density transit/VPS ASNs and marks truly net-new nodes with a `New` badge.
  - **IPv6 Exit Purity Scoring (`proxycheck.io/v2`)**: Automatically runs a cached, rate-limit-aware HTTPS purity lookup when `my.ippure.com/v1/info` omits `fraudScore` (such as IPv6 exits) or times out, applying a non-residential IPv6 floor (`R18` / `R08` ISP) so IPv6 exits get real risk scores without fake `R00`.
  - **Hard Per-Probe Deadlines (`withTimeoutOrNull`)**: Enforces strict total-duration caps on TCP, TLS, WebSocket, IPPure, CF Turnstile shield, and ProxyCheck probes so half-open slow streams can never stall coroutines until scan end.
  - **CF Turnstile Shield Check & Live Pool Sync (`GET /pool-context`)**: Optional `challenges.cloudflare.com/turnstile/v0/api.js` probe blocks mitigated dirty exits (`CF Blocked`). Compatible Workers exposing read-only `GET /pool-context` let clients display `In Pool` badges, skip already-pooled duplicates on upload, and seed active `/24` subnets.
  - **Expanded Public Feeds**: Adds `ipdb.api.030101.xyz` and `vfarid/cf-clean-ips` alongside existing jsDelivr/GitHub sources (12h cache, strict 1 MB / 5s bounds).
- **v1.2.0 Highlights**:
  - **Latency Gating (`maxTlsMs`)**: App enforces configurable max TLS handshake latency (default `1200 ms`, `200–5000 ms` in Settings/JSON import) before early-stop, secondary probes, and default uploads.
  - **IPv4 vs. IPv6 Exit Integrity**: Fixes missing `fraudScore` fields on IPv6 exits from `my.ippure.com/v1/info` (never mapped to fake `R0`/`R00`; explicitly shown as `R--` and excluded from default clean uploads when unscored). Ranks pure IPv4 direct-exit nodes ahead of IPv6/dual-stack and unknown-exit nodes, with explicit `IPv4` / `IPv6` / `Broadcast` badges.
  - **Smart RFC 6455 WS `101` Check (Default ON)**: Enabled by default in Settings with bounded timeouts, verifying `101 Switching Protocols` + `Sec-WebSocket-Accept` cleanly and rendering `WS` badges without false-dropping non-WS trace endpoints.
  - **IPPure Retry & Upload Transparency**: Adds 1 bounded retry (`retryOnceOnNull`) on transient errors, exact per-reason upload filter skip counts (`CF-blocked`, `in-pool`, `R--`, `R>60`, `slow`, `non-res`, `CF`, `self-exit`, `:80`), localized unconfigured-Worker feedback, and contextual empty-state hints.
  - **UI & Visual Polish**: Clipped circular icon ripples, adaptive multi-line badge wrapping, untruncated 2-line IPv6 exit metadata, and monochrome Apple HIG segmented controls.
- **Hybrid High-Hit Candidate Engine (v1.1.0+)**: Combines curated active public ProxyIP feeds (cached 12h via HTTPS jsDelivr CDN), active `/24` neighbor expansion, high-density IDC/VPS ASNs, and small-ratio residential ISP exploration — interleaved so real hits surface within seconds while staying lightweight.
- **Optional CF Official Ranges (Local/Export Only)**: Disabled by default to keep third-party ProxyIP queues clean. When toggled on in Settings, Cloudflare official Anycast ranges are scanned for local display and export, and **unconditionally excluded from Worker `/ingest` uploads**.
- **Minimal Native Footprint**: Pure Kotlin + XML ViewBinding + Material 3 (no Jetpack Compose overhead), R8 minified & resource-shrunk release APKs (~1.5–3 MB).
- **Zero Speed-Test Design**: Lightweight TCP connectivity + minimal TLS/HTTP verification (`GENERIC_TRACE` with `h=` host rewrite protection or `CUSTOM_HTTP` status/header match) + optional RFC 6455 WebSocket upgrade verification.
- **Cross-/24 Anti-Sequential Sampling**: Virtually buckets large ASN prefixes by `/24` without memory spikes, shuffles across distinct `/24` blocks, and picks randomized host octets with 30-day SQLite cooldown deduplication.
- **Real-Time Residential & Self-Exit Detection**: Only initial TLS hits are queried through the candidate `ip:port` to `https://my.ippure.com/v1/info` (enforcing Android system CA trust and `HostnameVerifier`) to classify True Residential vs. Broadcast vs. Datacenter, risk score (`R00`–`R99`), real exit country, and immediately block self-exit false positives matching the device's own public IP.
- **Foreground Keep-Alive & Battery Guard**: Uses `foregroundServiceType="dataSync"`, bounded `PARTIAL_WAKE_LOCK`, automatic checkpoint persistence, and battery protection that pauses `NORMAL` scans below 20% unplugged battery.
- **Encrypted Credential Storage**: Worker URL and Bearer Token are stored strictly in Android `EncryptedSharedPreferences` (AES-256-GCM / AES-256-SIV). If Android KeyStore is unavailable, credentials are never downgraded to plaintext storage. Supports one-click JSON config import.
- **Bilingual UI**: Built-in English and Simplified Chinese (`Follow System` / `English` / `简体中文`) with live switching.

## Scan Profiles & Compliance

| Profile | Ports | Concurrency (TCP / TLS) | Rate Limiter | Cap & Stop Condition | Deep-Dive |
|---|---|---|---|---|---|
| **Gentle (Default)** | `:443` only | `20 / 10` | `20 req/s` (±25% jitter) | Max `1,500` IPs or stop at `20` valid hits | Disabled |
| **Normal** | `:443` first + `:8443`, `:2053`, `:2083` round-robin | `80 / 40` | Unthrottled | Up to `6,000` IPs; auto-pauses `<20%` unplugged battery | `+16` random IPs per hit `/24` |

> **Compliance Notice**: This software is intended strictly for authorized network diagnostics, connectivity testing, and educational research. Keep the default **Gentle** profile on mobile networks and always comply with local laws, ISP terms of service, and target rate limits.

## Build Flavors (`oss` vs `personal`)

Two product flavors are provided so both editions can be installed side by side on the same device:

- **`oss`** (`io.github.cfedgescanner` — *CFEdgeScanner*): Generic open-source defaults (`GENERIC_TRACE`, `speed.cloudflare.com`, `/cdn-cgi/trace`, empty Worker URL). Zero private endpoints.
- **`personal`** (`io.github.cfedgescanner.personal` — *CFEdgeScanner Personal*): Reads optional non-secret defaults from the Git-ignored `local.personal.properties` file (`CUSTOM_HTTP` mode). Falls back cleanly to empty/generic values if the file is absent.

### Building Locally

1. Clone the repository and open it in Android Studio (or use JDK 17+ and Android SDK 35).
2. *(Optional, for `personal` flavor)* Copy `local.personal.properties.example` to `local.personal.properties` and edit your non-secret probe/Worker defaults. **Never put Bearer tokens in `local.personal.properties`** — import tokens at runtime inside Settings.
3. *(Optional, for signed Release builds)* Place your release keystore at `signing/release.jks` and create `signing/signing.properties` (ignored by Git):
   ```properties
   storeFile=signing/release.jks
   storePassword=YOUR_STORE_PASSWORD
   keyAlias=cfedgescanner
   keyPassword=YOUR_KEY_PASSWORD
   ```
   If `signing/signing.properties` is not present, release builds gracefully fall back to the debug signing config.
4. Run unit tests and build APKs:
   ```bash
   ./gradlew testOssDebugUnitTest
   ./gradlew assembleOssRelease assemblePersonalRelease
   ```
   Outputs:
   - `app/build/outputs/apk/oss/release/app-oss-release.apk`
   - `app/build/outputs/apk/personal/release/app-personal-release.apk`

## Worker & Consumer Integration

1. Deploy the Cloudflare Worker from `worker/` and bind `EDGE_KV` plus `MOBILE_INGEST_TOKEN` via `wrangler secret put`.
2. Deploy the downstream consumer from `consumer/` (`pull_mobile_queue.py`) to read `MOBILE_QUEUE.txt` via the Cloudflare KV REST API with race-safe diff writeback and write to an isolated `mobile_candidates.txt` file.
3. In the Android app, open **Settings -> Worker Sync -> Import JSON** and paste:
   ```json
   {
     "workerUrl": "https://ingest.example.com",
     "token": "YOUR_BEARER_TOKEN"
   }
   ```
   Optional keys (`sniHost`, `probePath`, `expectStatus`, `expectHeader`, `includeCfOfficial`, `maxTlsMs`) are also supported in the same JSON payload.

## License

[MIT](LICENSE)
