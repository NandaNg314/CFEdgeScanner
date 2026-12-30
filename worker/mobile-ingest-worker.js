/**
 * Standalone Mobile Queue Ingest Cloudflare Worker (Open-Source Edition)
 * 独立移动端中转队列写入 Cloudflare Worker（开源通用版）
 *
 * Design & Security Contract / 设计约束与安全边界：
 * 1. Web Standard APIs only (zero Node.js built-in imports); algorithmically identical
 *    to the private production Worker.
 *    纯 Web Standard API，无任何 Node.js 内置模块依赖；与自用生产版算法完全同源。
 * 2. Reads and writes ONLY two dedicated keys in EDGE_KV: MOBILE_QUEUE.txt and
 *    MOBILE_QUEUE_META.json. Never touches ADD.txt or config.json.
 *    仅读写 EDGE_KV 下的两个独立键：MOBILE_QUEUE.txt 与 MOBILE_QUEUE_META.json，
 *    绝不触碰主节点池的 ADD.txt 或 config.json。
 * 3. Constant-time Bearer token authentication using SHA-256 digests and 32-byte XOR
 *    accumulation to prevent length and timing side channels.
 *    所有端点采用 SHA-256 摘要 + 32 字节逐字节异或的恒定时间 Bearer 鉴权，杜绝长度与时序侧信道。
 * 4. Enforces strict payload limit (65,536 bytes), batch limit (500 lines), FIFO queue
 *    cap (2,000 entries), and filters non-public IPv4 ranges, 15 official Cloudflare
 *    CIDRs, 25 public DNS IPs, and port 80.
 *    严格执行 65536 字节请求体上限、500 条单批上限、2000 条队列上限（FIFO 淘汰最旧条目），
 *    并硬排除非公网 IPv4、15 个 Cloudflare 官方段、25 个公共 DNS 及 80 端口。
 *
 * Required Bindings & Secrets (configure via Wrangler; never hardcode) / 所需绑定与密钥：
 * - KV Namespace Binding: EDGE_KV
 * - Secret: MOBILE_INGEST_TOKEN (high-entropy string, length >= 16)
 */

const QUEUE_KEY = "MOBILE_QUEUE.txt";
const META_KEY = "MOBILE_QUEUE_META.json";

const MAX_PAYLOAD_BYTES = 65536;
const MAX_BATCH_SIZE = 500;
const MAX_QUEUE_SIZE = 2000;
const MIN_TOKEN_LENGTH = 16;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

// Reject any ASCII control character (\x00-\x1f, \x7f) to prevent newline/log/protocol injection.
// 禁止行内出现任何 ASCII 控制字符（含 \x00-\x1f 与 \x7f），防止换行/日志/协议注入。
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

// Strict decimal IPv4 octet without leading-zero ambiguity (0 or 1..999; checked <= 255 below).
// 严格匹配单个无前导零的十进制段（0 或 1..999，后续再校验 <= 255）。
const STRICT_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;

// Strict positive integer port without leading zeros (1..99999; checked <= 65535 below).
// 严格匹配无前导零的正整数端口（1..99999，后续再校验 <= 65535）。
const STRICT_PORT_RE = /^[1-9]\d{0,4}$/;

// Strict 2-letter uppercase ISO country code tag (#cc=XX).
// 严格匹配合法 2 字母大写 ISO 国码标签。
const STRICT_CC_TAG_RE = /^cc=([A-Z]{2})$/;

// Case-insensitive check for cc= tag prefix.
// 判断标签是否尝试以 cc= 形式传参（大小写不敏感）。
const CC_PREFIX_RE = /^cc=/i;

// Safe character set for invalid cc= values before dropping; anything else is rejected as malformed.
// 标签中允许的安全字符集（超出即视为畸形注入并拒绝整行）。
const SAFE_CC_VALUE_RE = /^[A-Za-z0-9_-]*$/;

// Reserved / anonymous / placeholder ISO country codes excluded from tags.
// 严格排除的保留/匿名/占位 ISO 国码。
const EXCLUDED_COUNTRY_CODES = new Set(["XX", "ZZ", "T1", "A1", "A2", "O1"]);

// Non-public IPv4 CIDRs (14 ranges: RFC1918, loopback, link-local, CGNAT, TEST-NET, multicast, reserved).
// 非公网 IPv4 CIDR 列表（共 14 段：私网、回环、链路本地、CGNAT、文档测试、组播、保留/广播）。
const NON_PUBLIC_IPV4_CIDRS = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
];

// Official Cloudflare IPv4 CIDRs (15 ranges).
// Cloudflare 官方 IPv4 CIDR 列表（共 15 段）。
const CF_OFFICIAL_IPV4_CIDRS = [
  "173.245.48.0/20",
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "141.101.64.0/18",
  "108.162.192.0/18",
  "190.93.240.0/20",
  "188.114.96.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "162.158.0.0/15",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
];

// Public DNS resolver IP blocklist (25 IPs).
// 公共 DNS IP 黑名单（共 25 个）。
const PUBLIC_DNS_IPS = new Set([
  "1.1.1.1",
  "1.0.0.1",
  "1.1.1.2",
  "1.0.0.2",
  "1.1.1.3",
  "1.0.0.3",
  "8.8.8.8",
  "8.8.4.4",
  "9.9.9.9",
  "149.112.112.112",
  "208.67.222.222",
  "208.67.220.220",
  "223.5.5.5",
  "223.6.6.6",
  "119.29.29.29",
  "114.114.114.114",
  "114.114.115.115",
  "94.140.14.14",
  "94.140.15.15",
  "180.76.76.76",
  "2.2.2.2",
  "4.2.2.1",
  "4.2.2.2",
  "76.76.2.0",
  "76.76.10.0",
]);

/**
 * Parse an IPv4 string strictly into an unsigned 32-bit integer; reject leading zeros or out-of-range octets.
 * 严格解析 IPv4 字符串为无符号 32 位整数；拒绝任何前导零、越界或非法字符。
 * @param {string} ip
 * @returns {number | null}
 */
function parseStrictIpv4ToInt(ip) {
  if (typeof ip !== "string") return null;
  const parts = ip.split(".");
  if (parts.length !== 4) return null;

  let value = 0;
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    if (!STRICT_OCTET_RE.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

/**
 * Pre-compile CIDR strings into [networkInt, maskInt] tuples at module load.
 * 预编译 CIDR 列表为 [networkInt, maskInt] 元组，避免每请求重复拆分计算。
 * @param {string[]} cidrs
 * @returns {Array<[number, number]>}
 */
function compileCidrRanges(cidrs) {
  return cidrs.map((cidr) => {
    const [baseIp, bitsStr] = cidr.split("/");
    const bits = Number(bitsStr);
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    const baseInt = parseStrictIpv4ToInt(baseIp);
    return [(baseInt & mask) >>> 0, mask];
  });
}

const NON_PUBLIC_RANGES = compileCidrRanges(NON_PUBLIC_IPV4_CIDRS);
const CF_OFFICIAL_RANGES = compileCidrRanges(CF_OFFICIAL_IPV4_CIDRS);

/**
 * Check whether an unsigned 32-bit IPv4 integer matches any compiled CIDR range.
 * 判断 32 位无符号 IPv4 整数是否落入指定 CIDR 集合。
 * @param {number} ipInt
 * @param {Array<[number, number]>} ranges
 * @returns {boolean}
 */
function isIpInRanges(ipInt, ranges) {
  for (let i = 0; i < ranges.length; i++) {
    const [net, mask] = ranges[i];
    if (((ipInt & mask) >>> 0) === net) {
      return true;
    }
  }
  return false;
}

/**
 * Build a JSON response with mandatory security headers.
 * 构造统一带安全头的 JSON 响应。
 * @param {unknown} payload
 * @param {number} status
 * @returns {Response}
 */
function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

/**
 * Build a plain-text response with mandatory security headers.
 * 构造统一带安全头的纯文本响应。
 * @param {string} text
 * @param {number} status
 * @returns {Response}
 */
function textResponse(text, status = 200) {
  return new Response(text, {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

/**
 * Compute the 32-byte SHA-256 digest of a UTF-8 string.
 * 计算字符串的 SHA-256 摘要（固定 32 字节）。
 * @param {string} input
 * @returns {Promise<Uint8Array>}
 */
async function sha256Bytes(input) {
  const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(input));
  return new Uint8Array(digest);
}

/**
 * Compare two 32-byte digests in constant time using byte-wise XOR accumulation.
 * 恒定时间比对两个 32 字节摘要，逐字节异或累加，杜绝短路时序泄漏。
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {boolean}
 */
function constantTimeEqual32(a, b) {
  if (a.length !== 32 || b.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Verify Bearer token authentication in constant time.
 * Case-insensitively matches "Bearer " with outer trim and no extra spaces;
 * requires env.MOBILE_INGEST_TOKEN to be a string of length >= 16.
 * 执行恒定时间 Bearer Token 鉴权（大小写不敏感匹配 "Bearer " 前缀，要求密钥长度 >= 16）。
 * @param {Request} request
 * @param {Record<string, unknown>} env
 * @returns {Promise<boolean>}
 */
async function verifyBearerAuth(request, env) {
  const expectedToken = env && typeof env.MOBILE_INGEST_TOKEN === "string"
    ? env.MOBILE_INGEST_TOKEN
    : "";
  if (expectedToken.length < MIN_TOKEN_LENGTH) {
    return false;
  }

  const authHeader = request.headers.get("Authorization");
  if (!authHeader) {
    return false;
  }

  const trimmed = authHeader.trim();
  const match = /^bearer (\S+)$/i.exec(trimmed);
  if (!match) {
    return false;
  }

  const providedToken = match[1];
  const [providedHash, expectedHash] = await Promise.all([
    sha256Bytes(providedToken),
    sha256Bytes(expectedToken),
  ]);
  return constantTimeEqual32(providedHash, expectedHash);
}

/**
 * Stream-read request body with a hard byte limit.
 * Checks Content-Length first and enforces cumulative chunk byte length to prevent chunked bypass.
 * 流式读取请求体并严格限制最大字节数，先检 Content-Length 再逐块累计防 chunked 绕过。
 * @param {Request} request
 * @param {number} maxBytes
 * @returns {Promise<{ ok: true, text: string } | { ok: false, tooLarge: true }>}
 */
async function readRequestTextLimited(request, maxBytes) {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null) {
    const trimmedLen = contentLengthHeader.trim();
    if (/^\d+$/.test(trimmedLen) && Number(trimmedLen) > maxBytes) {
      return { ok: false, tooLarge: true };
    }
  }

  if (!request.body) {
    return { ok: true, text: "" };
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, tooLarge: true };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (let i = 0; i < chunks.length; i++) {
    merged.set(chunks[i], offset);
    offset += chunks[i].byteLength;
  }
  try {
    return { ok: true, text: TEXT_DECODER.decode(merged) };
  } catch {
    return { ok: false, invalidUtf8: true };
  }
}

/**
 * Extract raw lines according to Content-Type: application/json (entries / text) or text/plain.
 * 按 Content-Type 提取原始行列表，支持 application/json（entries / text）与 text/plain。
 * @param {Request} request
 * @param {string} bodyText
 * @returns {{ ok: true, rawLines: string[] } | { ok: false, status: number, error: string }}
 */
function extractRawLines(request, bodyText) {
  const rawContentType = (request.headers.get("Content-Type") || "")
    .split(";")[0]
    .trim()
    .toLowerCase();

  if (rawContentType === "application/json") {
    let parsed;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      return { ok: false, status: 400, error: "invalid_json" };
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: "invalid_json" };
    }

    const hasEntries = Object.prototype.hasOwnProperty.call(parsed, "entries");
    const hasText = Object.prototype.hasOwnProperty.call(parsed, "text");
    if (!hasEntries && !hasText) {
      return { ok: false, status: 400, error: "invalid_json" };
    }

    const rawLines = [];
    if (hasEntries) {
      if (!Array.isArray(parsed.entries)) {
        return { ok: false, status: 400, error: "invalid_json" };
      }
      for (let i = 0; i < parsed.entries.length; i++) {
        if (typeof parsed.entries[i] !== "string") {
          return { ok: false, status: 400, error: "invalid_json" };
        }
        // Do not split entries elements on newlines to prevent batch-limit bypass via newline injection.
        // entries 单条元素不做换行拆分，防止借数组元素内嵌换行注入绕过单批计数限制。
        rawLines.push(parsed.entries[i]);
      }
    }

    if (hasText) {
      if (typeof parsed.text !== "string") {
        return { ok: false, status: 400, error: "invalid_json" };
      }
      if (parsed.text.length > 0) {
        const splitLines = parsed.text.split(/\r?\n/);
        for (let i = 0; i < splitLines.length; i++) {
          rawLines.push(splitLines[i]);
        }
      }
    }

    return { ok: true, rawLines };
  }

  if (rawContentType === "text/plain" || rawContentType === "") {
    if (bodyText.length === 0) {
      return { ok: true, rawLines: [] };
    }
    return { ok: true, rawLines: bodyText.split(/\r?\n/) };
  }

  return { ok: false, status: 415, error: "unsupported_media_type" };
}

/**
 * Skip blank lines and pure # comment lines; keep lines containing control characters
 * so the line validator can explicitly reject them.
 * 过滤掉空行与 # 开头纯注释行，保留含控制字符的可疑行交由行级校验器显式拒绝。
 * @param {string[]} rawLines
 * @returns {string[]}
 */
function filterCandidateLines(rawLines) {
  const candidates = [];
  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    if (CONTROL_CHAR_RE.test(line)) {
      candidates.push(line);
      continue;
    }
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      continue;
    }
    candidates.push(trimmed);
  }
  return candidates;
}

/**
 * Validate and normalize a single candidate line into { key, ip, port, cc }.
 * Rejection reasons: invalid_format / port_80 / non_public_ip / cf_official / public_dns.
 * 校验并归一化单条记录为 { key, ip, port, cc }，分类记录拒绝原因。
 * @param {string} rawLine
 * @returns {{ ok: true, entry: { key: string, ip: string, port: number, cc: string | null } } | { ok: false, reason: string }}
 */
function validateAndNormalizeLine(rawLine) {
  if (typeof rawLine !== "string" || CONTROL_CHAR_RE.test(rawLine)) {
    return { ok: false, reason: "invalid_format" };
  }

  const trimmed = rawLine.trim();
  if (!trimmed) {
    return { ok: false, reason: "invalid_format" };
  }

  // Parse main host[:port] segment and optional #cc=XX tag.
  // 解析主段与可选 #cc=XX 标签。
  let mainPart = trimmed;
  let cc = null;
  const hashIndex = trimmed.indexOf("#");
  if (hashIndex !== -1) {
    mainPart = trimmed.slice(0, hashIndex).trim();
    const tagPart = trimmed.slice(hashIndex + 1).trim();

    if (STRICT_CC_TAG_RE.test(tagPart)) {
      const code = tagPart.slice(3);
      if (!EXCLUDED_COUNTRY_CODES.has(code)) {
        cc = code;
      }
      // Drop excluded placeholder codes (XX/ZZ/T1/A1/A2/O1) while keeping valid ip:port.
      // 命中 XX/ZZ/T1/A1/A2/O1 时自动丢弃国码标签，保留合法 ip:port。
    } else if (CC_PREFIX_RE.test(tagPart)) {
      // Reject malformed cc= tags with suspicious characters; drop benign invalid values.
      // 以 cc= 开头但不满足合法 2 字母大写 ISO 国码：含非法注入字符时直接拒绝整行，否则丢弃无效标签。
      const rawValue = tagPart.slice(3);
      if (!SAFE_CC_VALUE_RE.test(rawValue)) {
        return { ok: false, reason: "invalid_format" };
      }
      cc = null;
    } else {
      // Drop non-#cc= tags; reject obvious injection markers or nested #.
      // 非 #cc= 标签一律丢弃，且拦截含多余 # 或明显标签注入特征的畸形串。
      if (tagPart.includes("#") || /[<>;"'`\\]/.test(tagPart)) {
        return { ok: false, reason: "invalid_format" };
      }
      cc = null;
    }
  }

  if (!mainPart) {
    return { ok: false, reason: "invalid_format" };
  }

  // Parse IPv4 and port (defaults to 443 when omitted).
  // 解析 IPv4 与端口（无端口默认 443）。
  const firstColon = mainPart.indexOf(":");
  let ipStr = mainPart;
  let port = 443;

  if (firstColon !== -1) {
    if (mainPart.indexOf(":", firstColon + 1) !== -1) {
      return { ok: false, reason: "invalid_format" };
    }
    ipStr = mainPart.slice(0, firstColon);
    const portStr = mainPart.slice(firstColon + 1);
    if (!STRICT_PORT_RE.test(portStr)) {
      return { ok: false, reason: "invalid_format" };
    }
    port = Number(portStr);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { ok: false, reason: "invalid_format" };
    }
  }

  const ipInt = parseStrictIpv4ToInt(ipStr);
  if (ipInt === null) {
    return { ok: false, reason: "invalid_format" };
  }

  if (port === 80) {
    return { ok: false, reason: "port_80" };
  }

  if (isIpInRanges(ipInt, NON_PUBLIC_RANGES)) {
    return { ok: false, reason: "non_public_ip" };
  }

  if (isIpInRanges(ipInt, CF_OFFICIAL_RANGES)) {
    return { ok: false, reason: "cf_official" };
  }

  if (PUBLIC_DNS_IPS.has(ipStr)) {
    return { ok: false, reason: "public_dns" };
  }

  const key = `${ipStr}:${port}`;
  return {
    ok: true,
    entry: { key, ip: ipStr, port, cc },
  };
}

/**
 * Format a normalized queue entry as "ip:port" or "ip:port#cc=XX".
 * 格式化单条队列记录为标准行文本（ip:port 或 ip:port#cc=XX）。
 * @param {{ key: string, cc: string | null }} entry
 * @returns {string}
 */
function formatEntry(entry) {
  return entry.cc ? `${entry.key}#cc=${entry.cc}` : entry.key;
}

/**
 * Parse existing MOBILE_QUEUE.txt into an ordered deduplicated array and key index map.
 * Reuses the strict validator so manually edited KV data cannot introduce malformed entries.
 * 解析现存 MOBILE_QUEUE.txt 为有序去重条目列表与索引映射，复用统一校验器防止脏数据混入。
 * @param {string | null} queueText
 * @returns {{ items: Array<{ key: string, ip: string, port: number, cc: string | null }>, indexMap: Map<string, number> }}
 */
function parseExistingQueue(queueText) {
  const items = [];
  const indexMap = new Map();

  if (typeof queueText !== "string" || queueText.length === 0) {
    return { items, indexMap };
  }

  const candidates = filterCandidateLines(queueText.split(/\r?\n/));
  for (let i = 0; i < candidates.length; i++) {
    const res = validateAndNormalizeLine(candidates[i]);
    if (!res.ok) continue;

    const existingIdx = indexMap.get(res.entry.key);
    if (existingIdx !== undefined) {
      if (!items[existingIdx].cc && res.entry.cc) {
        items[existingIdx].cc = res.entry.cc;
      }
      continue;
    }

    indexMap.set(res.entry.key, items.length);
    items.push(res.entry);
  }

  return { items, indexMap };
}

/**
 * Normalize a non-negative integer metric to guard against corrupted metadata.
 * 规范化非负整数统计值，避免脏元数据导致 NaN。
 * @param {unknown} value
 * @returns {number}
 */
function toNonNegativeInt(value) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : 0;
}

/**
 * Parse MOBILE_QUEUE_META.json defensively while preserving downstream consumer fields.
 * 解析 MOBILE_QUEUE_META.json，容忍空值或损坏 JSON 并保留下游消费记录字段。
 * @param {string | null} rawMetaText
 * @returns {Record<string, unknown>}
 */
function parseExistingMeta(rawMetaText) {
  let parsed = {};
  if (typeof rawMetaText === "string" && rawMetaText.trim().length > 0) {
    try {
      const obj = JSON.parse(rawMetaText);
      if (obj !== null && typeof obj === "object" && !Array.isArray(obj)) {
        parsed = obj;
      }
    } catch {
      parsed = {};
    }
  }

  return {
    ...parsed,
    queue_count: toNonNegativeInt(parsed.queue_count),
    last_uploaded_at: typeof parsed.last_uploaded_at === "string" ? parsed.last_uploaded_at : null,
    last_consumed_at: typeof parsed.last_consumed_at === "string" ? parsed.last_consumed_at : null,
    last_consumed_count: toNonNegativeInt(parsed.last_consumed_count),
    total_ingested: toNonNegativeInt(parsed.total_ingested),
    last_batch_accepted: toNonNegativeInt(parsed.last_batch_accepted),
    queue_rev: toNonNegativeInt(parsed.queue_rev),
  };
}

/**
 * Verify that the EDGE_KV binding is properly configured on env.
 * 检查 EDGE_KV 绑定是否有效配置。
 * @param {Record<string, unknown>} env
 * @returns {boolean}
 */
function hasEdgeKvBinding(env) {
  return Boolean(
    env &&
    env.EDGE_KV &&
    typeof env.EDGE_KV.get === "function" &&
    typeof env.EDGE_KV.put === "function"
  );
}

/**
 * Handle POST /ingest: validate, deduplicate, merge, FIFO-evict, and persist to KV when needed.
 * 处理 POST /ingest：读取、校验、去重合并、FIFO 淘汰并按需写回 KV。
 * @param {Request} request
 * @param {Record<string, unknown>} env
 * @returns {Promise<Response>}
 */
async function handleIngest(request, env) {
  const bodyResult = await readRequestTextLimited(request, MAX_PAYLOAD_BYTES);
  if (!bodyResult.ok) {
    if (bodyResult.invalidUtf8) {
      return jsonResponse({ error: "invalid_utf8" }, 400);
    }
    return jsonResponse(
      { error: "payload_too_large", max_bytes: MAX_PAYLOAD_BYTES },
      413
    );
  }

  const extracted = extractRawLines(request, bodyResult.text);
  if (!extracted.ok) {
    return jsonResponse({ error: extracted.error }, extracted.status);
  }

  const candidateLines = filterCandidateLines(extracted.rawLines);
  if (candidateLines.length > MAX_BATCH_SIZE) {
    return jsonResponse(
      { error: "batch_limit_exceeded", max: MAX_BATCH_SIZE },
      400
    );
  }

  // Validate all candidate lines and aggregate rejection reason counts.
  // 先执行行级校验，收集有效条目与拒绝原因分布。
  const validEntries = [];
  let rejected = 0;
  const rejectedReasons = {};

  for (let i = 0; i < candidateLines.length; i++) {
    const check = validateAndNormalizeLine(candidateLines[i]);
    if (check.ok) {
      validEntries.push(check.entry);
    } else {
      rejected += 1;
      rejectedReasons[check.reason] = (rejectedReasons[check.reason] || 0) + 1;
    }
  }

  // Skip KV reads for empty or all-rejected batches to save quota and narrow race windows.
  // 空批或全部非法的批次跳过 KV 读写，节省 Free 档额度并缩小竞态窗口。
  if (validEntries.length === 0) {
    return jsonResponse({
      ok: true,
      accepted: 0,
      added: 0,
      duplicate: 0,
      rejected,
      rejected_reasons: rejectedReasons,
      evicted: 0,
      queue_count: null,
      last_uploaded_at: null,
      last_consumed_at: null,
    });
  }

  const [rawQueueText, rawMetaText] = await Promise.all([
    env.EDGE_KV.get(QUEUE_KEY),
    env.EDGE_KV.get(META_KEY),
  ]);

  const { items: existingItems, indexMap } = parseExistingQueue(rawQueueText);
  const existingMeta = parseExistingMeta(rawMetaText);

  let items = existingItems;
  let added = 0;
  let duplicate = 0;
  let queueChanged = false;

  for (let i = 0; i < validEntries.length; i++) {
    const entry = validEntries[i];
    const existingIdx = indexMap.get(entry.key);
    if (existingIdx !== undefined) {
      duplicate += 1;
      // Upgrade an existing entry without #cc= when the new duplicate provides a valid country code.
      // 同一 (ip, port) 旧条无 #cc= 且新条带合法 #cc= 时升级补全标签。
      if (!items[existingIdx].cc && entry.cc) {
        items[existingIdx].cc = entry.cc;
        queueChanged = true;
      }
    } else {
      added += 1;
      indexMap.set(entry.key, items.length);
      items.push(entry);
      queueChanged = true;
    }
  }

  const accepted = validEntries.length;
  let evicted = 0;

  if (items.length > MAX_QUEUE_SIZE) {
    evicted = items.length - MAX_QUEUE_SIZE;
    items = items.slice(evicted);
    queueChanged = true;
  }

  let lastUploadedAt = existingMeta.last_uploaded_at;
  const lastConsumedAt = existingMeta.last_consumed_at;

  // Persist both KV keys only when queue content actually changed (idempotent retries save quota).
  // 仅当队列内容发生实际变化时写回 KV（幂等重复重传不消耗写入额度、不放大覆盖竞态窗口）。
  if (queueChanged) {
    lastUploadedAt = new Date().toISOString();
    const serializedQueue = items.length > 0
      ? `${items.map(formatEntry).join("\n")}\n`
      : "";

    const nextMeta = {
      ...existingMeta,
      queue_count: items.length,
      last_uploaded_at: lastUploadedAt,
      last_consumed_at: existingMeta.last_consumed_at,
      last_consumed_count: existingMeta.last_consumed_count,
      // Accumulate net new enqueued items so idempotent retries do not inflate total_ingested.
      // total_ingested 累计实际净增入队条数，避免幂等重传导致虚增。
      total_ingested: existingMeta.total_ingested + added,
      last_batch_accepted: accepted,
      queue_rev: existingMeta.queue_rev + 1,
    };

    await Promise.all([
      env.EDGE_KV.put(QUEUE_KEY, serializedQueue),
      env.EDGE_KV.put(META_KEY, JSON.stringify(nextMeta)),
    ]);
  }

  return jsonResponse({
    ok: true,
    accepted,
    added,
    duplicate,
    rejected,
    rejected_reasons: rejectedReasons,
    evicted,
    queue_count: items.length,
    last_uploaded_at: lastUploadedAt,
    last_consumed_at: lastConsumedAt,
  });
}

/**
 * Handle GET /status: compute live queue_count directly from MOBILE_QUEUE.txt alongside metadata.
 * 处理 GET /status：以 MOBILE_QUEUE.txt 实时有效行数为准返回队列状态与元数据。
 * @param {Record<string, unknown>} env
 * @returns {Promise<Response>}
 */
async function handleStatus(env) {
  const [rawQueueText, rawMetaText] = await Promise.all([
    env.EDGE_KV.get(QUEUE_KEY),
    env.EDGE_KV.get(META_KEY),
  ]);

  const { items } = parseExistingQueue(rawQueueText);
  const meta = parseExistingMeta(rawMetaText);

  return jsonResponse({
    ok: true,
    queue_count: items.length,
    last_uploaded_at: meta.last_uploaded_at,
    last_consumed_at: meta.last_consumed_at,
    last_consumed_count: meta.last_consumed_count,
    total_ingested: meta.total_ingested,
    queue_rev: meta.queue_rev,
    max_queue: MAX_QUEUE_SIZE,
    max_batch: MAX_BATCH_SIZE,
  });
}

const EU_ISO_SET = new Set([
  "DE", "NL", "GB", "FR", "CH", "AT", "SE", "FI", "NO", "DK",
  "PL", "IT", "ES", "IE", "BE", "CZ", "RO", "LV", "LT", "EE",
  "LU", "PT", "GR", "HU", "BG", "SK", "SI", "HR", "IS",
]);

const REGION_BUCKET_KEYS = ["SG", "HK", "JP", "US", "KR", "TW", "PH", "VN", "TR", "EU"];
const MAX_REGION_CIDRS = 120;

const CN_NAME_TO_ISO = [
  ["新加坡", "SG"],
  ["香港", "HK"],
  ["日本", "JP"],
  ["美国", "US"],
  ["韩国", "KR"],
  ["台湾", "TW"],
  ["菲律宾", "PH"],
  ["越南", "VN"],
  ["土耳其", "TR"],
  ["德国", "DE"],
  ["荷兰", "NL"],
  ["英国", "GB"],
  ["法国", "FR"],
  ["瑞士", "CH"],
  ["瑞典", "SE"],
  ["芬兰", "FI"],
  ["波兰", "PL"],
  ["意大利", "IT"],
  ["西班牙", "ES"],
  ["欧洲", "EU"],
];

const IATA_COLO_TO_REGION = {
  SIN: "SG",
  HKG: "HK",
  NRT: "JP",
  KIX: "JP",
  FUK: "JP",
  OKA: "JP",
  LAX: "US",
  SJC: "US",
  SEA: "US",
  ORD: "US",
  DFW: "US",
  IAD: "US",
  EWR: "US",
  MIA: "US",
  ATL: "US",
  DEN: "US",
  BOS: "US",
  PHX: "US",
  PDX: "US",
  ICN: "KR",
  TPE: "TW",
  KHH: "TW",
  MNL: "PH",
  CEB: "PH",
  CRK: "PH",
  SGN: "VN",
  HAN: "VN",
  DAD: "VN",
  IST: "TR",
  ADB: "TR",
  ESB: "TR",
  FRA: "EU",
  AMS: "EU",
  LHR: "EU",
  CDG: "EU",
  ZRH: "EU",
  VIE: "EU",
  ARN: "EU",
  HEL: "EU",
  OSL: "EU",
  CPH: "EU",
  WAW: "EU",
  MXP: "EU",
  MAD: "EU",
  DUB: "EU",
  BRU: "EU",
  PRG: "EU",
  OTP: "EU",
  RIX: "EU",
  VNO: "EU",
  TLL: "EU",
};

/**
 * Map a 2-letter ISO country code into one of the 7 region buckets (SG/HK/JP/US/KR/TW/EU).
 * 将 2 字母 ISO 国码映射到 7 个地区桶（SG/HK/JP/US/KR/TW/EU），其余返回 null。
 * @param {string | null} iso
 * @returns {string | null}
 */
function mapIsoToRegion(iso) {
  if (!iso) return null;
  let upper = iso.toUpperCase();
  if (upper === "UK") upper = "GB";
  if (upper === "EU") return "EU";
  if (
    upper === "SG" || upper === "HK" || upper === "JP" ||
    upper === "US" || upper === "KR" || upper === "TW" ||
    upper === "PH" || upper === "VN" || upper === "TR"
  ) {
    return upper;
  }
  if (EU_ISO_SET.has(upper)) return "EU";
  return null;
}

/**
 * Infer the region bucket from a pool remark using #cc=XX -> flag emoji -> Chinese name -> trailing IATA colo.
 * 从节点备注中按 #cc=XX -> 国旗 Emoji -> 中文国名 -> 末尾 3 字母 IATA colo 顺序识别地区。
 * @param {string} remark
 * @returns {string | null}
 */
function inferRegionFromAddRemark(remark) {
  if (typeof remark !== "string" || remark.length === 0) return null;

  // 1. Explicit cc=XX tag.
  const ccMatch = /\bcc=([A-Za-z]{2})\b/i.exec(remark);
  if (ccMatch) {
    const code = ccMatch[1].toUpperCase();
    if (!EXCLUDED_COUNTRY_CODES.has(code)) {
      const mapped = mapIsoToRegion(code);
      if (mapped) return mapped;
      return null;
    }
  }

  // 2. Unicode flag emoji Regional Indicator codepoint pair.
  const chars = Array.from(remark);
  for (let i = 0; i + 1 < chars.length; i++) {
    const cp1 = chars[i].codePointAt(0);
    const cp2 = chars[i + 1].codePointAt(0);
    if (
      cp1 !== undefined && cp2 !== undefined &&
      cp1 >= 0x1f1e6 && cp1 <= 0x1f1ff &&
      cp2 >= 0x1f1e6 && cp2 <= 0x1f1ff
    ) {
      const iso = String.fromCharCode(cp1 - 0x1f1e6 + 65, cp2 - 0x1f1e6 + 65);
      if (!EXCLUDED_COUNTRY_CODES.has(iso)) {
        const mapped = mapIsoToRegion(iso);
        if (mapped) return mapped;
        return null;
      }
    }
  }

  // 3. Chinese country name fallback.
  for (let i = 0; i < CN_NAME_TO_ISO.length; i++) {
    const [label, iso] = CN_NAME_TO_ISO[i];
    if (remark.includes(label)) {
      return mapIsoToRegion(iso);
    }
  }

  // 4. Trailing 3-letter Cloudflare IATA colo fallback.
  const coloMatch = /\b([A-Z]{3})\s*$/.exec(remark);
  if (coloMatch && Object.prototype.hasOwnProperty.call(IATA_COLO_TO_REGION, coloMatch[1])) {
    return IATA_COLO_TO_REGION[coloMatch[1]];
  }

  return null;
}

/**
 * Handle GET /pool-context: read-only view of the live pool KV key (defaults to "ADD.txt")
 * alongside queue status so companion clients can label already-pooled nodes and expand
 * region-isolated active /24s without cross-region contamination.
 * 处理 GET /pool-context：只读读取活跃池键值（默认 "ADD.txt"），返回去重 IP 与按地区分桶的 /24 种子段。
 * @param {Record<string, unknown>} env
 * @returns {Promise<Response>}
 */
async function handlePoolContext(env) {
  const poolKey = typeof env.POOL_KEY === "string" && env.POOL_KEY.trim() ? env.POOL_KEY.trim() : "ADD.txt";
  const [rawQueueText, rawMetaText, rawAddText] = await Promise.all([
    env.EDGE_KV.get(QUEUE_KEY),
    env.EDGE_KV.get(META_KEY),
    env.EDGE_KV.get(poolKey),
  ]);

  const { items } = parseExistingQueue(rawQueueText);
  const meta = parseExistingMeta(rawMetaText);
  const poolIps = [];
  const poolIpSet = new Set();
  const poolCidrs = [];
  const poolCidrSet = new Set();
  const poolCidrsByRegion = {};
  const poolRegionSets = {};
  for (let i = 0; i < REGION_BUCKET_KEYS.length; i++) {
    const rk = REGION_BUCKET_KEYS[i];
    poolCidrsByRegion[rk] = [];
    poolRegionSets[rk] = new Set();
  }
  let poolCount = 0;

  if (typeof rawAddText === "string" && rawAddText.length > 0) {
    const lines = rawAddText.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i].trim();
      if (!raw || raw.startsWith("#")) continue;
      const hashIdx = raw.indexOf("#");
      const mainPart = (hashIdx === -1 ? raw : raw.slice(0, hashIdx)).trim();
      const remark = hashIdx === -1 ? "" : raw.slice(hashIdx + 1).trim();
      if (!mainPart) continue;
      const ipPart = mainPart.split(":", 1)[0].trim();
      const ipInt = parseStrictIpv4ToInt(ipPart);
      if (ipInt === null || isIpInRanges(ipInt, NON_PUBLIC_RANGES)) continue;
      poolCount += 1;
      if (!isIpInRanges(ipInt, CF_OFFICIAL_RANGES) && !PUBLIC_DNS_IPS.has(ipPart)) {
        if (!poolIpSet.has(ipPart) && poolIps.length < 500) {
          poolIpSet.add(ipPart);
          poolIps.push(ipPart);
        }
        const octets = ipPart.split(".");
        const cidr24 = `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
        if (!poolCidrSet.has(cidr24) && poolCidrs.length < 300) {
          poolCidrSet.add(cidr24);
          poolCidrs.push(cidr24);
        }
        const regionKey = inferRegionFromAddRemark(remark);
        if (
          regionKey &&
          poolRegionSets[regionKey] &&
          !poolRegionSets[regionKey].has(cidr24) &&
          poolCidrsByRegion[regionKey].length < MAX_REGION_CIDRS
        ) {
          poolRegionSets[regionKey].add(cidr24);
          poolCidrsByRegion[regionKey].push(cidr24);
        }
      }
    }
  }

  return jsonResponse({
    ok: true,
    queue_count: items.length,
    last_uploaded_at: meta.last_uploaded_at,
    last_consumed_at: meta.last_consumed_at,
    last_consumed_count: meta.last_consumed_count,
    total_ingested: meta.total_ingested,
    queue_rev: meta.queue_rev,
    max_queue: MAX_QUEUE_SIZE,
    max_batch: MAX_BATCH_SIZE,
    pool_count: poolCount,
    pool_ips: poolIps,
    pool_cidrs: poolCidrs,
    pool_cidrs_by_region: poolCidrsByRegion,
  });
}

export default {
  /**
   * Cloudflare Worker Fetch entrypoint.
   * Cloudflare Worker Fetch 入口。
   * @param {Request} request
   * @param {Record<string, unknown>} env
   * @returns {Promise<Response>}
   */
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const isIngest = url.pathname === "/ingest" && request.method === "POST";
      const isStatus = url.pathname === "/status" && request.method === "GET";
      const isPoolContext = url.pathname === "/pool-context" && request.method === "GET";

      if (!isIngest && !isStatus && !isPoolContext) {
        return textResponse("Not Found", 404);
      }

      const authorized = await verifyBearerAuth(request, env);
      if (!authorized) {
        return jsonResponse({ error: "unauthorized" }, 401);
      }

      if (!hasEdgeKvBinding(env)) {
        return jsonResponse({ error: "kv_not_configured" }, 500);
      }

      if (isIngest) {
        return await handleIngest(request, env);
      }
      if (isPoolContext) {
        return await handlePoolContext(env);
      }
      return await handleStatus(env);
    } catch (err) {
      console.error(JSON.stringify({
        event: "mobile_ingest_unhandled_error",
        message: err instanceof Error ? err.message : "unknown_error",
      }));
      return jsonResponse({ error: "internal_error" }, 500);
    }
  },
};
