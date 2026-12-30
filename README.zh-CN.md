<div align="center">

# CFEdgeScanner

**极简轻量的安卓 Cloudflare 边缘节点初筛套件**
原生 Kotlin App · Cloudflare Worker 队列中转

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/Android-8.0%2B-3DDC84?logo=android&logoColor=white)
![Worker](https://img.shields.io/badge/Queue-Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white)

[English](README.md) | **简体中文**

<p align="center">
  <img src="docs/screenshots/zh-main.png" alt="CFEdgeScanner 安卓界面（简体中文）" width="300" />
</p>

</div>

## 下载（v1.3.5）

| 文件 | 说明 |
|---|---|
| `CFEdgeScanner-oss-v1.3.5.apk` | 原生安卓 App（约 2.2 MB，Android 8.0+，纯净通用默认配置） |
| `SHA256SUMS.txt` | 发布 APK 的 SHA-256 校验值 |

前往 [GitHub Releases](https://github.com/NandaNg314/CFEdgeScanner/releases/latest) 下载最新版本。

## 整体架构

```text
+-----------------------------------------------------------------------+
|  Android 客户端（CFEdgeScanner — oss 开源版 / personal 自用版）        |
|                                                                       |
|  1. 11 大地区预设（SG/HK/JP/US/KR/TW/PH/VN/TR/EU/全球多区，支持多选）|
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

- **v1.3.5 更新亮点**：
  - **新增「越南 VN」分区与 Worker 分桶**：内置实测活跃越南本土机房/商宽 ASN（`AS152992`、`AS150895`、`AS45896`、`AS131429`）、家宽探索 ASN（`AS18403`、`AS45899`、`AS7552`、`AS24086`）及活跃 `/24` 种子；Worker `/pool-context` 同步新增 `VN` 分桶。
  - **支持多选地区均衡扫描**：10 个普通地区芯片支持任意多选组合（如 `SG+JP+VN`），各候选槽位按区 Round-Robin 轮询防大国挤占；「全球多区」「导入自定义」自动保持互斥。
  - **首页/设置页双向关闭「扫错区过滤」**：首页地区卡片底部新增快捷开关（与设置页实时双向同步），关闭后可顺带保留并深挖扫出的其他地区洁净节点。
- **v1.3.4 既有特性**：
  - **首页真虚拟化列表（`ConcatAdapter`）**：移除 `NestedScrollView` 嵌套 `wrap_content` `RecyclerView`，彻底根治命中数百条时单帧 `onMeasure` 阻塞主线程与严重掉帧卡顿。
  - **500 ms 命中流节流与内存缓存**：扫描期间改为内存表维护 + 500 ms 合并排序推送（杜绝每命中 1 条就全表查 SQLite），并将线上池上下文驻留内存且消除主线程重复排序。
  - **内置深浅色主题手动切换（跟随系统 / 浅色 / 深色）**：完善原生 `values-night` 夜间色板并禁用系统强制二次反色（`forceDarkAllowed=false`），支持设置页一键锁定深色模式。
- **v1.3.3 既有特性**：
  - **新增「菲律宾 PH」「土耳其 TR」「全球多区」三大预设**：内置菲律宾与土耳其本地 IDC/家宽 ASN；「全球多区」采用按国家轮询均衡采样，防止美欧单一国家霸榜，高效覆盖小众/低价地区。
  - **接入 `hoooou` 每日 JSON 源与跨洲延迟自适应**：原生解析 `tr.json` / `res.json` / `apac.json`（严格排除 `KP` 等敏感区）；仅在保持默认 `1200 ms` 时对 `TR`/`EU`/`GLOBAL` 自动放宽至 `1800 ms`，手动修改值原样生效。
- **v1.3.2 既有特性**：
  - **收紧洁净上传默认阈值（`R≤30`，可自由调节）**：默认阈值从 `R≤60` 收紧至 **`R≤30`**（仅绿标纯净节点），支持在设置页或 JSON 导入（`maxUploadRisk`）中按 `0–100` 自定义（如 `20`）。
  - **严格匹配目标地区真实出口**：默认开启 `strictRegionMatch`，自动过滤非目标地区跨国出口（如借道 `SIN` 的 `MY`/`US`），且严禁对非本区出口触发同 `/24` 扩扫；同时从 `SG` 预设中移除跨国同 ASN 的 `AS149440`。
  - **新开扫描自动清理旧残余**：开始新扫描（非续扫断点）时自动清理已上传、假出口及 CF 盾拦截的历史条目，保留未上传有效节点。
- **v1.3.1 既有特性**：
  - **IPv6 `/64` 与同母鸡 `/48` 前缀纯净度缓存**：同一 `/64` 出口或同一 `(入站 /24, 出口 /48)` 母鸡池的随机后缀 IPv6 自动复用 `proxycheck.io/v2` 评分，大幅节省约 80% 查询配额。
  - **可选加密 `ProxyCheck API Key` 支持**：设置页与 JSON 导入（`proxyCheckKey`）均严格存入 `EncryptedSharedPreferences`，免费 Key 可将日额度提至 1,000 次/天；JSON 导入同时支持 `onlyCleanUpload`，并修复 Android 14+ 电池状态广播 `RECEIVER_EXPORTED` 注册警告。
  - **按地区隔离活跃池种子（`pool_cidrs_by_region`）**：`GET /pool-context` 按地区（`SG`/`HK`/`JP`/`US`/`KR`/`TW`/`EU`）分桶返回活跃 `/24` 段，单区扫描绝不再混入其他国家的活跃段；未标国码的 `ANY` 全球公开源仅在地区源稀缺（`< 40` 条）时限量兜底。
- **v1.3.0 既有特性**：
  - **智能热点 `/24` 扩扫与仅存活 IP 多端口探测**：备用端口（`:8443` / `:2053` / `:2083`）改为仅对 `:443` TCP 存活的 IP 动态入队探测，砍掉约 1.5 万次死 IP 空转超时；修复 `/24` 深挖预算被总队列长度卡死的问题（温和档首命中随机扩扫 `+12`，正常档首命中 `+48`、同段第 2 个命中 IP 触发整段 `/24` 扫描），优先采样高密度精品中转/VPS ASN，并实时标注 `新发现`。
  - **IPv6 出口纯净度评分（`proxycheck.io/v2`）**：当 `my.ippure.com/v1/info` 对 IPv6 出口省略 `fraudScore` 或超时时，自动调用带内存缓存与限流冷却的 HTTPS 多源评分（非真家宽 IPv6 设 `R18` 保底、ISP 设 `R08` 保底），补齐 IPv6 真实风险分并杜绝假 `R00`。
  - **全链路单次探测硬超时（`withTimeoutOrNull`）**：为 TCP、TLS、WS、IPPure、CF 盾与 ProxyCheck 全部加上总时长硬上限，彻底消除半开慢流拖到扫描结尾集中落库的问题。
  - **CF Turnstile 盾校验与线上池上下文同步（`GET /pool-context`）**：支持检测 `challenges.cloudflare.com/turnstile/v0/api.js` 拦截被盾脏出口（`CF盾拦截`）；兼容 Worker 只读接口 `GET /pool-context`，自动标识 `已在池中`、跳过重复上传并动态拉取活跃 `/24` 种子。
  - **扩展公开候选源**：新增 `ipdb.api.030101.xyz` 与 `vfarid/cf-clean-ips`（12 小时缓存，1 MB / 5s 限流）。
- **v1.2.0 既有特性**：
  - **延迟硬门禁（`maxTlsMs`）**：App 默认限制 TLS 握手延迟 `<= 1200 ms`（设置与 JSON 导入支持 `200–5000 ms`），超阈节点在早停计数、二次探测与默认上传前直接拦截。
  - **IPv4 与 IPv6 出口准确排序与标识**：修复 `my.ippure.com/v1/info` 对 IPv6 出口省略 `fraudScore` 导致的假 `R0`/`R00` 置顶问题（未评分项映射为 `-1` 并显示 `R--`，默认洁净上传排除未知风险分）；纯 IPv4 直出节点优先于 IPv6/双栈与未知出口，卡片新增 `IPv4`、`IPv6`、`广播` 标签。
  - **RFC 6455 WS `101` 校验（默认开启）**：默认启用有界超时 WebSocket 握手校验，精准验证 `101` + `Sec-WebSocket-Accept` 并展示 `WS` 标签，对返回 HTTP 200 的通用 trace 节点优雅跳过不误杀。
  - **IPPure 单次重试与过滤透明化**：瞬时超时/错误自动执行 1 次有界重试（降低 `R--`）；上传/导出卡片实时展示可上传数量与按原因分类的跳过明细（`CF盾拦截`、`已在池中`、`R--`、`R>60`、高延迟、非真家宽、CF 官方、假出口、`:80`），修复未配置 Worker 时的中英混杂提示。
  - **界面与视觉打磨**：圆形裁剪图标水波纹、自适应折行标签组、完整双行展示 IPv6 出口信息与 Apple HIG 单色分段控制器。
- **三合一高命中初筛引擎（v1.1.0+）**：融合公开活跃反代源（经 HTTPS jsDelivr CDN 拉取，本地 12 小时缓存）、活跃 `/24` 同段邻居扩散、高密度精品机房/VPS ASN 与小比例家宽 ISP 探索，交错混排，兼顾极低流量与快速出命中。
- **可选 CF 官方优选段（仅本地/导出）**：默认关闭以保持第三方反代队列纯净；在设置页开启后可一并扫描 Cloudflare 官方 15 个 Anycast 段供本地查看与复制导出，**上传 Worker 队列时无条件排除**。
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
