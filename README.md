<div align="center">

# CFEdgeScanner

**Lightweight Cloudflare edge node pre-screener for Android**
Native Kotlin App · Zero-WakeLock Root Module · Cloudflare Worker Ingest Queue

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/Android-8.0%2B-3DDC84?logo=android&logoColor=white)
![Root](https://img.shields.io/badge/Root-KernelSU%20%7C%20SukiSU%20%7C%20APatch%20%7C%20Magisk-0071E3)
![Worker](https://img.shields.io/badge/Queue-Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white)

**English** | [简体中文](README.zh-CN.md)

<p align="center">
  <img src="docs/screenshots/en-main.png" alt="CFEdgeScanner Android UI (English)" width="300" />
</p>

</div>

## Download (v1.2.0)

| Artifact | Description |
|---|---|
| `CFEdgeScanner-oss-v1.2.0.apk` | Native Android app (~2.2 MB, Android 8.0+, generic open-source defaults) |
| `CFEdgeScanner-Module-oss-v1.2.0.zip` | Silent zero-WakeLock Root module (`arm64` / `amd64`, KernelSU / SukiSU / APatch / Magisk) |
| `SHA256SUMS.txt` | SHA-256 checksums for all release artifacts |

Grab the latest release from [GitHub Releases](https://github.com/NandaNg314/CFEdgeScanner/releases/latest).

## Architecture

```text
+-----------------------------------------------------------------------+
|  Android Client (CFEdgeScanner — oss / personal flavors)              |
|                                                                       |
|  1. Preset Regions (SG/HK/JP/US/KR/TW/EU) or Custom ASN/CIDR/IP/CSV   |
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

- **What's New in v1.2.0**:
  - **Latency Gating (`maxTlsMs` / `max_rtt_ms`)**: App enforces configurable max TLS handshake latency (default `1200 ms`, `200–5000 ms` in Settings/JSON import) and Module enforces `max_rtt_ms` (default `1000 ms`) before early-stop, secondary probes, and default uploads.
  - **IPv4 vs. IPv6 Exit Integrity**: Fixes missing `fraudScore` fields on IPv6 exits from `my.ippure.com/v1/info` (never mapped to fake `R0`/`R00`; explicitly shown as `R--` / `RN/A` and excluded from default clean uploads). Ranks pure IPv4 direct-exit nodes ahead of IPv6/dual-stack and unknown-exit nodes, with explicit `IPv4` / `IPv6` / `Broadcast` badges.
  - **Smart RFC 6455 WS `101` Check (Default ON)**: Enabled by default in both App and Module with bounded timeouts, verifying `101 Switching Protocols` + `Sec-WebSocket-Accept` cleanly and rendering `WS` badges without false-dropping non-WS trace endpoints.
  - **IPPure Retry & Upload Transparency**: Adds 1 bounded retry (`retryOnceOnNull` / `ProbeIPPure`) on transient errors, exact per-reason upload filter skip counts (`R--`, `R>60`, `slow`, `non-res`, `CF`, `self-exit`, `:80`), localized unconfigured-Worker feedback, and contextual empty-state hints.
  - **Mobile WebUI & Visual Polish**: Zero-horizontal-scroll stacked hit cards on narrow screens, symmetric 2x2 action grid, region filter chips, two-tap `Clear Cooldown` (`--clear-seen`), 3-tier clipboard copy (`navigator.clipboard` -> `execCommand` -> selectable modal), auto-retry on cold-open `window.ksu` race, clipped circular icon ripples, and monochrome Apple HIG segmented controls.
- **Hybrid High-Hit Candidate Engine (v1.1.0+)**: Combines curated active public ProxyIP feeds (cached 12h/24h via HTTPS jsDelivr CDN, skipping large feeds on cellular), active `/24` neighbor expansion, high-density IDC/VPS ASNs, and small-ratio residential ISP exploration — interleaved so real hits surface within seconds while staying lightweight.
- **Optional CF Official Ranges (Local/Export Only)**: Disabled by default to keep third-party ProxyIP queues clean. When toggled on in Settings / WebUI, Cloudflare official Anycast ranges are scanned for local display and export, and **unconditionally excluded from Worker `/ingest` uploads**.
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

## Silent Root Module Edition (`module/`)

For rooted Android devices (**KernelSU / SukiSU / APatch / Magisk**), a standalone, zero-ART, ultra-low-power module edition is provided in `module/` (pure static Go daemon, zero `system/` overlay, zero WakeLock):

- **Burst-and-Sleep (Zero WakeLock)**: Blocks in kernel `CLOCK_MONOTONIC` sleep (`nanosleep`) during Deep Doze (~0 mA extra standby drain), starts 25s after `boot_completed` with `nice -n 19`, `ionice -c 3`, `oom_score_adj=500`, `flock` singleton guard, and crash backoff.
- **Six-Layer Adaptive Guards**:
  1. Hard gates: battery `<30%` unplugged, battery temp `>=39.0°C`, 1-min CPU load `>20.0`, or offline -> skip immediately.
  2. Network-aware strategies: **`eco` (default)** runs every `25m` on Wi-Fi (`160` IPs, `6 IP/s`, early-stop at `4` hits) and `60m` on cellular (`60` IPs, `4 IP/s`, early-stop at `2` hits), with mild boost when charging + cool + Wi-Fi; **`wifi_charging`** runs only when charging on Wi-Fi; **`balanced`** runs slightly faster.
  3. Hard daily traffic meter (`CountingDialer`, including TCP handshake + failed-dial estimates): default **`12 MB/day` total / `3 MB/day` cellular** cap; stops uploading and sleeps once reached.
  4. Weighted core-region rotation (`SG/HK/JP/US` 2x) + cross-`/24` shuffled sampling + 30-day disk cooldown (`seen_ips.tsv`, auto-prunes >35 days).
  5. Minimal probe + real CA-verified `my.ippure.com/v1/info` + self-exit blocking.
  6. Deferred batch upload (500-item `{"entries":[...]}` chunks, `>=5` items or `>=30m`, HTTPS-only with redirects disabled).
- **WebUI & Magisk Action**: Bilingual KernelSU/SukiSU/APatch WebUI (`webroot/index.html`) with **non-blocking background probe launch and live 2s polling** (`probing` lock status), mobile stacked hit cards, region filter chips, `IPv4`/`IPv6`/`WS`/`Broadcast` badges, `max_rtt_ms` control, two-tap cooldown clear (`--clear-seen`), 3-tier clipboard fallback, plus Magisk `action.sh` summary/trigger.
- **Runtime Token Setup (strictly `0600`, never bundled in ZIP)**:
  ```sh
  printf '%s' 'YOUR_BEARER_TOKEN' | su -c '/data/adb/modules/cfedge_scanner/bin/cfedge-daemon --set-token-stdin'
  ```
- **Build Both Module ZIPs Locally** (requires Go 1.24+, Python 3.10+, Node.js, and POSIX `bash` / Git Bash on Windows):
  ```bash
  python module/build_module.py
  ```
  Outputs:
  - `module/dist/CFEdgeScanner-Module-oss-v1.2.0.zip`
  - `module/dist/CFEdgeScanner-Module-personal-v1.2.0.zip`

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
