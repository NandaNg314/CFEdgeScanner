<div align="center">

# CFEdgeScanner

**极简轻量的安卓 Cloudflare 边缘节点初筛套件**
原生 Kotlin App · 零 WakeLock 静默 Root 模块 · Cloudflare Worker 队列中转

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/Android-8.0%2B-3DDC84?logo=android&logoColor=white)
![Root](https://img.shields.io/badge/Root-KernelSU%20%7C%20SukiSU%20%7C%20APatch%20%7C%20Magisk-0071E3)
![Worker](https://img.shields.io/badge/Queue-Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white)

[English](README.md) | **简体中文**

<p align="center">
  <img src="docs/screenshots/zh-main.png" alt="CFEdgeScanner 安卓界面（简体中文）" width="300" />
</p>

</div>

## 下载（v1.2.0）

| 文件 | 说明 |
|---|---|
| `CFEdgeScanner-oss-v1.2.0.apk` | 原生安卓 App（约 2.2 MB，Android 8.0+，纯净通用默认配置） |
| `CFEdgeScanner-Module-oss-v1.2.0.zip` | 后台静默零 WakeLock Root 模块（`arm64` / `amd64`，兼容 KernelSU / SukiSU / APatch / Magisk） |
| `SHA256SUMS.txt` | 全部发布资产的 SHA-256 校验值 |

前往 [GitHub Releases](https://github.com/NandaNg314/CFEdgeScanner/releases/latest) 下载最新版本。

## 整体架构

```text
+-----------------------------------------------------------------------+
|  Android 客户端（CFEdgeScanner — oss 开源版 / personal 自用版）        |
|                                                                       |
|  1. 7 大地区预设（SG/HK/JP/US/KR/TW/EU）或自定义粘贴/导入 ASN/CIDR/IP  |
|  2. RIPEstat 主源 + HackerTarget 备源（含熔断保护 + 7 天 SQLite 缓存） |
|  3. 严格过滤（硬排除全部非公网、15 个 CF 官方 IPv4 段、25 个公共 DNS） |
|  4. 跨 /24 随机打散无放回抽样 + 30 天冷却去重 + 断点续传持久化         |
|  5. 零测速探测：TCP -> 极轻 TLS/HTTP（可选 RFC 6455 WebSocket 校验）   |
|  6. 实时辨家宽：直连候选节点 TLS 查 my.ippure.com/v1/info              |
|     （系统 CA + 主机名强校验，当场识别并拦截本机假出口）               |
+-----------------------------------+-----------------------------------+
                                    | HTTPS POST /ingest（Bearer Token）
                                    | （500 条自动分批，附 #cc=XX 标签）
                                    v
+-----------------------------------------------------------------------+
|  Cloudflare Worker 上报队列（worker/）                                |
|  POST /ingest（Bearer 鉴权）  |  GET /status（Bearer 鉴权）           |
|  仅读写独立键 MOBILE_QUEUE.txt 与 MOBILE_QUEUE_META.json              |
+-----------------------------------+-----------------------------------+
                                    | CF KV REST API（拉取 + 差集回写）
                                    v
+-----------------------------------------------------------------------+
|  下游消费端（consumer/）                                              |
|  防并发丢单消费 -> 写入独立 mobile_candidates.txt                     |
|  绝不污染手工维护的 extra.txt                                         |
+-----------------------------------------------------------------------+
```

## 核心特性

- **v1.2.0 更新亮点**：
  - **延迟硬门禁（`maxTlsMs` / `max_rtt_ms`）**：App 默认限制 TLS 握手延迟 `<= 1200 ms`（设置与 JSON 导入支持 `200–5000 ms`），模块默认限制 `max_rtt_ms = 1000 ms`；超阈节点在早停计数、二次探测与默认上传前直接拦截。
  - **IPv4 与 IPv6 出口准确排序与标识**：修复 `my.ippure.com/v1/info` 对 IPv6 出口省略 `fraudScore` 导致的假 `R0`/`R00` 置顶问题（统一映射为 `-1` 并显示 `R--` / `RN/A`，默认洁净上传排除未知风险分）；纯 IPv4 直出节点优先于 IPv6/双栈与未知出口，卡片新增 `IPv4`、`IPv6`、`广播` 标签。
  - **RFC 6455 WS `101` 校验（默认开启）**：App 与模块默认启用有界超时 WebSocket 握手校验，精准验证 `101` + `Sec-WebSocket-Accept` 并展示 `WS` 标签，对返回 HTTP 200 的通用 trace 节点优雅跳过不误杀。
  - **IPPure 单次重试与过滤透明化**：瞬时超时/错误自动执行 1 次有界重试（降低 `R--`）；上传/导出卡片实时展示可上传数量与按原因分类的跳过明细（`R--`、`R>60`、高延迟、非真家宽、CF 官方、假出口、`:80`），修复未配置 Worker 时的中英混杂提示。
  - **移动端 WebUI 与视觉打磨**：窄屏零横向滚动堆叠卡片、对称 2x2 操作栏、地区筛选芯片、二次确认清空冷却池（`--clear-seen`）、三级剪贴板兜底（`navigator.clipboard` -> `execCommand` -> 可选复制弹窗）、冷启动 `window.ksu` 注入竞态自动重试、圆形裁剪图标水波纹与 Apple HIG 单色分段控制器。
- **三合一高命中初筛引擎（v1.1.0+）**：融合公开活跃反代源（经 HTTPS jsDelivr CDN 拉取，App 缓存 12h / 模块缓存 24h 且蜂窝下跳过大源）、活跃 `/24` 同段邻居扩散、高密度精品机房/VPS ASN 与小比例家宽 ISP 探索，交错混排，兼顾极低流量与快速出命中。
- **可选 CF 官方优选段（仅本地/导出）**：默认关闭以保持第三方反代队列纯净；在设置 / WebUI 开启后可一并扫描 Cloudflare 官方 15 个 Anycast 段供本地查看与复制导出，**上传 Worker 队列时无条件排除**。
- **极致轻量原生构建**：纯 Kotlin + 原生 XML View + Material 3（零 Jetpack Compose 依赖负担），Release 开启 R8 混淆与资源裁剪，包体仅约 1.5–3 MB。
- **零测速低流量探测**：快速 TCP 探活 + 极轻 TLS/HTTP 校验（支持 `GENERIC_TRACE` 校验 `h=` 防 Host 改写，或 `CUSTOM_HTTP` 自定义状态码与响应头关键字校验）+ 可选 RFC 6455 WebSocket 握手校验。
- **跨 `/24` 防顺序扫描打散**：大网段虚拟按 `/24` 分桶不爆内存，跨不同 `/24` 随机抽样随机主机位，杜绝连续顺序扫描特征；内置 30 天 SQLite 冷却去重与 35 天自动清理。
- **实时真家宽识别与假出口拦截**：仅对初筛命中的少量节点经目标 `ip:port` 直连 `https://my.ippure.com/v1/info`（严格校系统 CA 证书与 `HostnameVerifier`），实时区分真家宽、广播与机房，展示风险分（`R00`–`R99`）与真实出口国，并比对本机公网 IP 当场拦截假出口。
- **前台保活与低电量保护**：`foregroundServiceType="dataSync"` + 超时上限 `PARTIAL_WAKE_LOCK` + 断点持久化；正常档在未充电且电量 `<20%` 时自动暂停并保存续扫断点。
- **硬件级加密存储**：Worker 地址与 Bearer Token 严格存入 `EncryptedSharedPreferences`（AES-256-GCM / AES-256-SIV），KeyStore 异常时仅提示错误，**绝不降级明文落盘**；支持设置页一键导入 JSON 配置。
- **内置中英双语**：支持跟随系统 / English / 简体中文即时切换。

## 双档位说明与合规声明

| 档位 | 端口策略 | 并发（TCP / TLS） | 限速 | 封顶与停止条件 | 同段深挖 |
|---|---|---|---|---|---|
| **温和低特征（默认）** | 仅 `:443` | `20 / 10` | `20/s`（±25% 抖动） | 单次最多 `1500` IP 或有效命中 `20` 个即停 | 关闭 |
| **正常档** | `:443` 首轮优先 + `:8443` / `:2053` / `:2083` 轮扫 | `80 / 40` | 无强制限速 | 最多 `6000` IP；未充电电量 `<20%` 自动暂停 | 命中 `/24` 随机深挖 `16` IP |

> **合规声明**：本工具仅用于合法授权的网络连通性诊断与技术研究。在移动网络或共享网络下建议始终使用默认的**温和低特征档**，请严格遵守所在地区法律法规、运营商合理使用条款及目标服务限流策略。

## 双版本构建（`oss` 与 `personal`）

项目采用双 Product Flavor 设计，两个版本拥有不同包名，可在同一台安卓设备并存安装：

- **`oss`**（`io.github.cfedgescanner` — *CFEdgeScanner*）：开源通用版，默认 `GENERIC_TRACE` + `speed.cloudflare.com` + `/cdn-cgi/trace`，不含任何私有配置。
- **`personal`**（`io.github.cfedgescanner.personal` — *CFEdgeScanner Personal*）：自用版，从被 `.gitignore` 严格忽略的 `local.personal.properties` 读取非机密默认探针与 Worker URL（若文件不存在则自动回退通用默认值，确保公开克隆直接编译通过）。

### 本地编译步骤

1. 克隆本仓库，准备 JDK 17+ 与 Android SDK 35。
2. *（可选，仅构建 `personal` 自用版时需要）* 复制 `local.personal.properties.example` 为 `local.personal.properties` 并填写个人默认参数。**严禁将 Bearer Token 写入任何属性文件或源码**，Token 请在安装后通过设置页加密导入。
3. *（可选，Release 正式签名）* 将签名证书放到 `signing/release.jks`，并创建被 Git 忽略的 `signing/signing.properties`：
   ```properties
   storeFile=signing/release.jks
   storePassword=你的密钥库密码
   keyAlias=cfedgescanner
   keyPassword=你的密钥密码
   ```
   若无此文件，构建脚本会自动优雅回退使用 debug 签名以便开发者直接编译测试。
4. 运行本地单元测试并构建双版本 Release APK：
   ```bash
   ./gradlew testOssDebugUnitTest
   ./gradlew assembleOssRelease assemblePersonalRelease
   ```
   构建产物路径：
   - `app/build/outputs/apk/oss/release/app-oss-release.apk`
   - `app/build/outputs/apk/personal/release/app-personal-release.apk`

## 后台静默极省电 Root 模块版（`module/`）

面向已 Root 安卓设备（**KernelSU / SukiSU / APatch / Magisk**），仓库内置零 ART 开销、零 `system/` overlay、零 WakeLock 的独立后台静默模块版（纯静态 Go 守护进程）：

- **零 WakeLock 微脉冲休眠**：99% 时间阻塞在内核 `CLOCK_MONOTONIC` 定时器中，随 Deep Doze 自动挂起（待机额外功耗近 0 mA）；开机完成后延迟 `25s` 以 `nice -n 19` + `ionice -c 3` + `oom_score_adj=500` 启动，内置 `flock` 单例锁与防崩溃指数退避。
- **六重自适应省电与低流量门禁**：
  1. 硬门禁：未充电电量 `<30%`、电池温度 `>=39.0℃`、1 分钟负载 `>20.0` 或离线时直接跳过休眠；
  2. 网络感知三档策略：**`eco`（默认）** Wi-Fi 下每 `25 分钟` 最多 `160 IP`（`6 IP/s`，命中 `4` 个即停）、蜂窝数据下每 `60 分钟` 最多 `60 IP`（`4 IP/s`，命中 `2` 个即停），低温插电 Wi-Fi 温和加成；另有 **`wifi_charging`**（仅充电+Wi-Fi）与 **`balanced`**（均衡长跑）档；
  3. 每日流量硬预算（`CountingDialer` 含握手与失败拨号估算）：默认总上限 **`12 MB/天`**、蜂窝独立上限 **`3 MB/天`**，超限立即停扫并停止上传；
  4. 核心 4 区（`SG/HK/JP/US`）2 倍权重自动轮转 + 跨 `/24` 随机打散抽样 + 30 天磁盘冷却（自动清理 `>35` 天记录）；
  5. 极轻初筛 + 系统 CA 强校验 `my.ippure.com/v1/info` 辨家宽与拦截 `self_exit` 假出口；
  6. 攒批延迟上传（每批最多 `500` 条 `{"entries":[...]}`，满 `5` 条或满 `30 分钟` 触发，严格仅允许 HTTPS 且禁重定向）。
- **双语 WebUI 与 Magisk Action**：内置兼容 KernelSU / SukiSU / APatch 的中英双语 WebUI（`webroot/index.html`），支持**后台异步非阻塞启动探测与 2 秒自动状态轮询**（防假超时）、窄屏堆叠卡片、地区筛选芯片、`IPv4`/`IPv6`/`WS`/`广播` 标签、`max_rtt_ms` 控制、二次确认清空冷却池（`--clear-seen`）、三级剪贴板兜底，以及 Magisk `action.sh` 状态/触发入口。
- **运行时安全写入 Token（严格 `0600`，绝不打入 ZIP）**：
  ```sh
  printf '%s' 'YOUR_BEARER_TOKEN' | su -c '/data/adb/modules/cfedge_scanner/bin/cfedge-daemon --set-token-stdin'
  ```
- **本地打包双版本刷机包**（需 Go 1.24+、Python 3.10+、Node.js 与 POSIX `bash` / Windows Git Bash）：
  ```bash
  python module/build_module.py
  ```
  产物：
  - `module/dist/CFEdgeScanner-Module-oss-v1.2.0.zip`
  - `module/dist/CFEdgeScanner-Module-personal-v1.2.0.zip`

## Worker 与消费端对接指南

1. 参考 `worker/` 部署 Cloudflare Worker 上报队列，绑定 `EDGE_KV` 并通过 `wrangler secret put` 安全配置 `MOBILE_INGEST_TOKEN`。
2. 参考 `consumer/` 部署消费端（`pull_mobile_queue.py`），经 Cloudflare KV REST API 以二次读差集防丢单模式拉取至独立 `mobile_candidates.txt`。
3. 在手机端打开 **设置 -> Worker 同步配置 -> 一键导入 JSON**，粘贴：
   ```json
   {
     "workerUrl": "https://ingest.example.com",
     "token": "YOUR_BEARER_TOKEN"
   }
   ```
   同一 JSON 亦支持可选字段 `sniHost`、`probePath`、`expectStatus`、`expectHeader`、`includeCfOfficial`、`maxTlsMs`。

## 开源协议

[MIT](LICENSE)
