package io.github.cfedgescanner.core

import io.github.cfedgescanner.core.MiniJson.booleanOrNull
import io.github.cfedgescanner.core.MiniJson.intOrNull
import io.github.cfedgescanner.core.MiniJson.stringOrNull
import io.github.cfedgescanner.model.HitResult
import io.github.cfedgescanner.model.ImportConfigResult
import io.github.cfedgescanner.model.ScanConfig
import java.net.URI
import java.security.MessageDigest
import java.util.Base64

data class HttpResponseData(
    val statusCode: Int,
    val statusLine: String,
    val headers: Map<String, List<String>>,
    val body: String
) {
    fun firstHeader(name: String): String? =
        headers[name.lowercase()]?.firstOrNull()

    fun allHeaderValuesJoined(): String = buildString {
        for ((k, values) in headers) {
            for (v in values) {
                append(k).append(": ").append(v).append('\n')
            }
        }
    }
}

data class ProbeValidationResult(
    val passed: Boolean,
    val colo: String = "",
    val reason: String = ""
)

data class IppureInfo(
    val exitIp: String,
    val fraudScore: Int,
    val isResidential: Boolean,
    val isBroadcast: Boolean,
    val realCountry: String,
    val asn: Int,
    val org: String,
    val isSelfExit: Boolean
)

data class ProxyCheckInfo(
    val ip: String,
    val risk: Int?,
    val proxy: String?,
    val type: String?,
    val asn: Int,
    val org: String,
    val countryCode: String
)

data class ProxyCheckScoredResult(
    val fraudScore: Int,
    val isResidential: Boolean,
    val countryCode: String,
    val asn: Int,
    val org: String
)

/**
 * Structured outcome of upload/export filtering with exact per-reason drop counts.
 * 上传/导出筛选结果及各拦截原因精确计数。
 */
data class UploadFilterResult(
    val eligible: List<HitResult>,
    val totalInput: Int,
    val skippedPort80: Int = 0,
    val skippedSelfExit: Int = 0,
    val skippedCfShield: Int = 0,
    val skippedCfOfficial: Int = 0,
    val skippedSlow: Int = 0,
    val skippedUnknownRisk: Int = 0,
    val skippedHighRisk: Int = 0,
    val skippedNonResidential: Int = 0,
    val skippedInPool: Int = 0,
    val ipv6EligibleCount: Int = 0
) {
    val totalSkipped: Int get() = totalInput - eligible.size
}

/**
 * Pure-logic HTTP/Trace/WebSocket/IPPure response parsers, sorting and upload filters.
 * 纯逻辑探针响应解析、校验、防假出口识别、排序与上传筛选工具。
 */
object ProbeParser {

    const val DEFAULT_MAX_TLS_MS = ScanConfig.DEFAULT_MAX_TLS_MS
    const val DEFAULT_FAR_REGION_MAX_TLS_MS = 1800
    const val MIN_MAX_TLS_MS = 200
    const val MAX_MAX_TLS_MS = 5000

    const val DEFAULT_MAX_UPLOAD_RISK = ScanConfig.DEFAULT_MAX_UPLOAD_RISK
    const val MIN_MAX_UPLOAD_RISK = 0
    const val MAX_MAX_UPLOAD_RISK = 100

    private const val WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private val COLO_REGEX = Regex("^[A-Z]{3}$")
    private val CF_RAY_COLO_REGEX = Regex("-([A-Za-z]{3})$")
    private val ISO_COUNTRY_REGEX = Regex("^[A-Za-z]{2}$")
    private val RESERVED_COUNTRY_CODES = setOf("XX", "ZZ", "T1", "A1", "A2", "O1", "KP")
    private val IPV6_CHARS_REGEX = Regex("^[0-9a-fA-F:.]+$")
    private val KNOWN_RES_ISPS = listOf(
        "optage", "sony", "ntt", "kddi", "softbank", "hkt", "hkbn",
        "pccw", "cht", "hinet", "kt ", "korea telecom", "skb", "sk broadband",
        "singnet", "singtel", "starhub", "viewqwest", "m1 ", "comcast", "at&t", "verizon"
    )

    fun isKnownResidentialOrg(org: String): Boolean {
        val low = org.trim().lowercase()
        if (low.isEmpty()) return false
        return KNOWN_RES_ISPS.any { low.contains(it) }
    }

    /**
     * Parses proxycheck.io/v2 JSON response map into per-IP info entries.
     * Returns null when status is denied/error so caller can apply cooldown.
     */
    @Suppress("UNCHECKED_CAST")
    fun parseProxyCheckMap(jsonText: String): Map<String, ProxyCheckInfo>? {
        val trimmed = jsonText.trim()
        val start = trimmed.indexOf('{')
        val end = trimmed.lastIndexOf('}')
        if (start < 0 || end <= start) return null
        val root = MiniJson.parseObject(trimmed.substring(start, end + 1)) ?: return null
        val status = root.stringOrNull("status")?.lowercase().orEmpty()
        if (status == "denied" || status == "error") return null

        val out = LinkedHashMap<String, ProxyCheckInfo>()
        for ((key, value) in root) {
            if (key == "status" || key == "message" || key == "query time") continue
            val obj = value as? Map<String, Any?> ?: continue
            val rawAsn = obj.stringOrNull("asn").orEmpty().trim()
            val asn = if (rawAsn.startsWith("AS", ignoreCase = true)) {
                rawAsn.substring(2).trim().toIntOrNull() ?: 0
            } else {
                rawAsn.toIntOrNull() ?: 0
            }
            val risk = obj.intOrNull("risk")?.takeIf { it in 0..100 }
            val proxy = obj.stringOrNull("proxy")?.trim()?.lowercase()
            val type = obj.stringOrNull("type")?.trim()
            val org = obj.stringOrNull("organisation", "provider")?.trim().orEmpty()
            val cc = obj.stringOrNull("isocode", "countryCode")?.trim()?.uppercase().orEmpty()
            out[key.trim()] = ProxyCheckInfo(
                ip = key.trim(),
                risk = risk,
                proxy = proxy,
                type = type,
                asn = asn,
                org = org,
                countryCode = cc
            )
        }
        return out
    }

    /**
     * Computes composite purity risk score for IPv6 exits (or IPPure-timeout hits)
     * matching server-side multi-source purity logic so IPv6 never gets fake R00.
     */
    fun computeProxyCheckScoring(
        exitIp: String,
        ingressIp: String,
        exitInfo: ProxyCheckInfo?,
        ingressInfo: ProxyCheckInfo?,
        existingIsResidential: Boolean,
        existingCountry: String,
        existingAsn: Int,
        existingOrg: String
    ): ProxyCheckScoredResult? {
        val targetInfo = exitInfo ?: ingressInfo ?: return null
        val targetIp = exitIp.ifBlank { ingressIp }
        val exitIsV6 = isIpv6Address(targetIp)
        val mergedOrg = existingOrg.ifBlank { targetInfo.org }.ifBlank { ingressInfo?.org.orEmpty() }
        val mergedCc = existingCountry.ifBlank { targetInfo.countryCode }.ifBlank { ingressInfo?.countryCode.orEmpty() }
        val mergedAsn = if (existingAsn > 0) existingAsn else if (targetInfo.asn > 0) targetInfo.asn else (ingressInfo?.asn ?: 0)
        val pcType = targetInfo.type.orEmpty().trim()
        val pcTypeLow = pcType.lowercase()
        val isHosting = pcTypeLow.contains("hosting")
        val isProxyYes = targetInfo.proxy == "yes"

        val inferredRes = existingIsResidential ||
            (pcType.equals("ISP", ignoreCase = true) && !isProxyYes && isKnownResidentialOrg(mergedOrg))

        var base = when {
            targetInfo.risk != null -> {
                if (exitIsV6 && !inferredRes) {
                    val floor = if (!isHosting && isKnownResidentialOrg(mergedOrg)) 8 else 18
                    maxOf(targetInfo.risk, floor)
                } else {
                    targetInfo.risk
                }
            }
            isProxyYes -> 75
            isHosting -> 42
            else -> if (exitIsV6 && !inferredRes) 28 else 26
        }

        if (isProxyYes) {
            base += if (pcTypeLow.contains("compromised")) 20 else 12
        }
        if (ingressInfo != null && exitIp.isNotBlank() && !exitIp.equals(ingressIp, ignoreCase = true) && ingressInfo.proxy == "yes") {
            base += 10
        }
        if (inferredRes && targetInfo.risk != null && targetInfo.risk <= 25) {
            base = maxOf(0, base - 5)
        }

        return ProxyCheckScoredResult(
            fraudScore = base.coerceIn(0, 100),
            isResidential = inferredRes,
            countryCode = mergedCc,
            asn = mergedAsn,
            org = mergedOrg
        )
    }

    /**
     * Parses region-grouped seed CIDRs string: "SG:1.2.3.0/24,4.5.6.0/24;HK:7.8.9.0/24".
     */
    fun parsePersonalSeedCidrs(raw: String): Map<String, List<String>> {
        if (raw.isBlank()) return emptyMap()
        val result = LinkedHashMap<String, List<String>>()
        for (group in raw.split(';')) {
            val colon = group.indexOf(':')
            if (colon <= 0) continue
            val region = group.substring(0, colon).trim().uppercase()
            val cidrs = group.substring(colon + 1).split(',')
                .map { it.trim() }
                .filter { it.contains('/') }
                .distinct()
            if (region.isNotEmpty() && cidrs.isNotEmpty()) {
                result[region] = cidrs
            }
        }
        return result
    }

    /**
     * Returns true if [ip] looks like an IPv6 address literal (no DNS lookup).
     */
    fun isIpv6Address(ip: String): Boolean {
        val clean = ip.trim()
        if (clean.length < 2 || !clean.contains(':')) return false
        return IPV6_CHARS_REGEX.matches(clean)
    }

    /**
     * Parses a standard or compressed IPv6 address literal into 8 16-bit hextets (0..0xFFFF)
     * without performing any DNS lookup. Returns null for malformed literals.
     */
    fun expandIpv6Hextets(ip: String): IntArray? {
        val clean = ip.trim().substringBefore('%')
        if (clean.isEmpty() || !clean.contains(':')) return null
        if (clean.contains(":::")) return null
        val doubleColonIdx = clean.indexOf("::")
        if (doubleColonIdx >= 0 && clean.indexOf("::", doubleColonIdx + 2) >= 0) return null

        val result = IntArray(8)
        if (doubleColonIdx >= 0) {
            val leftPart = clean.substring(0, doubleColonIdx)
            val rightPart = clean.substring(doubleColonIdx + 2)
            val leftTokens = if (leftPart.isEmpty()) emptyList() else leftPart.split(':')
            val rightTokens = if (rightPart.isEmpty()) emptyList() else rightPart.split(':')
            if (leftTokens.size + rightTokens.size >= 8) return null

            for (i in leftTokens.indices) {
                val v = parseHextet(leftTokens[i]) ?: return null
                result[i] = v
            }
            val rightOffset = 8 - rightTokens.size
            for (i in rightTokens.indices) {
                val v = parseHextet(rightTokens[i]) ?: return null
                result[rightOffset + i] = v
            }
            return result
        } else {
            val tokens = clean.split(':')
            if (tokens.size != 8) return null
            for (i in 0 until 8) {
                val v = parseHextet(tokens[i]) ?: return null
                result[i] = v
            }
            return result
        }
    }

    private fun parseHextet(token: String): Int? {
        if (token.isEmpty() || token.length > 4) return null
        return token.toIntOrNull(16)?.takeIf { it in 0..0xFFFF }
    }

    /**
     * Returns canonical IPv6 prefix cache key for the first [prefixHextets] groups
     * (4 = /64, 3 = /48), e.g. "v6p64:2a0e:97c0:07d4:3643".
     */
    fun ipv6PrefixKey(ip: String, prefixHextets: Int = 4): String? {
        if (prefixHextets !in 1..8) return null
        val hextets = expandIpv6Hextets(ip) ?: return null
        val bits = prefixHextets * 16
        return buildString {
            append("v6p").append(bits).append(':')
            for (i in 0 until prefixHextets) {
                if (i > 0) append(':')
                append(hextets[i].toString(16).padStart(4, '0'))
            }
        }
    }

    /**
     * Returns canonical "a.b.c" /24 key for a valid IPv4 string.
     */
    fun ipv4Slash24Key(ip: String): String? {
        val clean = ip.trim()
        val parts = clean.split('.')
        if (parts.size != 4) return null
        for (p in parts) {
            val n = p.toIntOrNull() ?: return null
            if (n !in 0..255) return null
        }
        return "${parts[0]}.${parts[1]}.${parts[2]}"
    }

    /**
     * Clamps user-configured max TLS handshake latency threshold into safe bounds.
     */
    fun normalizeMaxTlsMs(raw: Int?): Int {
        if (raw == null) return DEFAULT_MAX_TLS_MS
        return raw.coerceIn(MIN_MAX_TLS_MS, MAX_MAX_TLS_MS)
    }

    /**
     * Automatically relaxes the default 1200ms TLS cap to 1800ms for far intercontinental
     * presets (TR / EU / GLOBAL) so legitimate remote residential exits are not dropped.
     * Explicit user overrides are always respected verbatim.
     */
    fun effectiveMaxTlsMsForRegion(configuredMaxTlsMs: Int, regionId: String): Int {
        val norm = normalizeMaxTlsMs(configuredMaxTlsMs)
        val tokens = regionId.split(',', '+', ' ')
            .map { it.trim().uppercase() }
            .filter { it.isNotEmpty() }
        return if (norm == DEFAULT_MAX_TLS_MS && tokens.any { it == "TR" || it == "EU" || it == "GLOBAL" }) {
            DEFAULT_FAR_REGION_MAX_TLS_MS
        } else {
            norm
        }
    }

    /**
     * Clamps user-configured clean upload fraud-score threshold into 0..100 (default 30).
     */
    fun normalizeMaxUploadRisk(raw: Int?): Int {
        if (raw == null) return DEFAULT_MAX_UPLOAD_RISK
        return raw.coerceIn(MIN_MAX_UPLOAD_RISK, MAX_MAX_UPLOAD_RISK)
    }

    /**
     * Checks whether a hit's verified exit country matches the selected region preset.
     * Returns true when no target filter is active (CUSTOM) or exit country is temporarily unknown.
     */
    fun isTargetRegionExitMatch(realCountry: String, targetCountries: Set<String>): Boolean {
        if (targetCountries.isEmpty()) return true
        val cc = realCountry.trim().uppercase()
        if (cc.isEmpty()) return true
        return cc in targetCountries
    }

    /**
     * Returns true if [value] contains any ASCII control char (<= 0x1F, 0x7F) or space (0x20).
     * 防止 CRLF / 控制字符 / 空白注入 HTTP 请求行或响应头。
     */
    fun hasControlOrWhitespace(value: String): Boolean =
        value.any { it.code <= 0x20 || it.code == 0x7F }

    /**
     * Validates SNI/Host header value: non-empty, no whitespace/control chars, and no '/', '@', ':', '\\'.
     */
    fun isSafeSniHost(host: String): Boolean {
        if (host.isEmpty() || hasControlOrWhitespace(host)) return false
        for (ch in host) {
            if (ch == '/' || ch == '@' || ch == ':' || ch == '\\') return false
        }
        return true
    }

    /**
     * Validates HTTP probe path: starts with '/' and contains no whitespace or control characters.
     */
    fun isSafeProbePath(path: String): Boolean {
        if (path.isEmpty() || !path.startsWith("/")) return false
        return !hasControlOrWhitespace(path)
    }

    /**
     * Validates Bearer Token: non-empty and free of whitespace or control characters.
     */
    fun isSafeBearerToken(token: String): Boolean {
        if (token.isEmpty()) return false
        return !hasControlOrWhitespace(token)
    }

    /**
     * Validates strict HTTPS Worker base URL via java.net.URI:
     * requires https scheme, non-blank host, and forbids userInfo, query, fragment, and control chars.
     */
    fun isSafeWorkerUrl(url: String): Boolean {
        if (url.isEmpty() || hasControlOrWhitespace(url)) return false
        val uri = runCatching { URI(url) }.getOrNull() ?: return false
        if (!"https".equals(uri.scheme, ignoreCase = true)) return false
        val host = uri.host
        if (host.isNullOrBlank() || !isSafeSniHost(host)) return false
        if (uri.rawUserInfo != null) return false
        if (uri.rawQuery != null) return false
        if (uri.rawFragment != null) return false
        return true
    }

    /**
     * Parses raw HTTP/1.x response text (headers + body), including chunked transfer decoding.
     */
    fun parseHttpResponse(rawResponse: String): HttpResponseData? {
        if (rawResponse.isBlank()) return null
        val crlfSplit = rawResponse.indexOf("\r\n\r\n")
        val lfSplit = rawResponse.indexOf("\n\n")
        val (headSection, rawBody) = when {
            crlfSplit >= 0 && (lfSplit < 0 || crlfSplit < lfSplit) ->
                rawResponse.substring(0, crlfSplit) to rawResponse.substring(crlfSplit + 4)
            lfSplit >= 0 ->
                rawResponse.substring(0, lfSplit) to rawResponse.substring(lfSplit + 2)
            else -> rawResponse to ""
        }

        val lines = headSection.split(Regex("\r?\n")).filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null
        val statusLine = lines[0].trim()
        if (!statusLine.startsWith("HTTP/", ignoreCase = true)) return null
        val statusParts = statusLine.split(Regex("\\s+"))
        val statusCode = statusParts.getOrNull(1)?.toIntOrNull() ?: return null

        val headers = LinkedHashMap<String, MutableList<String>>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            headers.getOrPut(name) { ArrayList(2) }.add(value)
        }

        val isChunked = headers["transfer-encoding"]?.any {
            it.contains("chunked", ignoreCase = true)
        } == true
        val decodedBody = if (isChunked) decodeChunkedBody(rawBody) else rawBody

        return HttpResponseData(
            statusCode = statusCode,
            statusLine = statusLine,
            headers = headers,
            body = decodedBody
        )
    }

    /**
     * Decodes HTTP/1.1 Transfer-Encoding: chunked body safely.
     */
    fun decodeChunkedBody(raw: String): String {
        val sb = StringBuilder()
        var pos = 0
        val len = raw.length
        while (pos < len) {
            val lineEnd = raw.indexOf('\n', pos)
            if (lineEnd < 0) break
            val sizeLine = raw.substring(pos, lineEnd).trim().substringBefore(';').trim()
            val chunkSize = sizeLine.toIntOrNull(16) ?: return raw
            if (chunkSize < 0) return raw
            pos = lineEnd + 1
            if (chunkSize == 0) break
            val end = (pos + chunkSize).coerceAtMost(len)
            sb.append(raw, pos, end)
            pos = end
            if (pos < len && raw[pos] == '\r') pos++
            if (pos < len && raw[pos] == '\n') pos++
        }
        return if (sb.isEmpty()) raw else sb.toString()
    }

    /**
     * Validates GENERIC_TRACE mode:
     * - HTTP 200
     * - server header contains "cloudflare"
     * - cf-ray header present
     * - trace body h= matches expectedSniHost (prevents Host rewriting proxies)
     * - trace body colo= is a 3-letter IATA code
     */
    fun validateGenericTrace(
        response: HttpResponseData,
        expectedSniHost: String
    ): ProbeValidationResult {
        if (response.statusCode != 200) {
            return ProbeValidationResult(false, reason = "status=${response.statusCode}")
        }
        val server = response.firstHeader("server").orEmpty()
        if (!server.contains("cloudflare", ignoreCase = true)) {
            return ProbeValidationResult(false, reason = "missing cloudflare server header")
        }
        val cfRay = response.firstHeader("cf-ray").orEmpty()
        if (cfRay.isBlank()) {
            return ProbeValidationResult(false, reason = "missing cf-ray")
        }

        val traceMap = HashMap<String, String>()
        for (line in response.body.lineSequence()) {
            val eq = line.indexOf('=')
            if (eq > 0) {
                val k = line.substring(0, eq).trim()
                val v = line.substring(eq + 1).trim()
                traceMap[k] = v
            }
        }

        val hostField = traceMap["h"].orEmpty()
        if (!hostField.equals(expectedSniHost.trim(), ignoreCase = true)) {
            return ProbeValidationResult(false, reason = "host mismatch: h=$hostField")
        }

        val colo = traceMap["colo"].orEmpty().uppercase()
        if (!COLO_REGEX.matches(colo)) {
            return ProbeValidationResult(false, reason = "invalid colo=$colo")
        }

        return ProbeValidationResult(true, colo = colo)
    }

    /**
     * Validates CUSTOM_HTTP mode:
     * - statusCode == expectedStatus
     * - server contains "cloudflare"
     * - cf-ray present
     * - if expectedHeaderSubstr non-blank, response headers contain it (case-insensitive)
     */
    fun validateCustomHttp(
        response: HttpResponseData,
        expectedStatus: Int,
        expectedHeaderSubstr: String
    ): ProbeValidationResult {
        if (response.statusCode != expectedStatus) {
            return ProbeValidationResult(false, reason = "status=${response.statusCode} != $expectedStatus")
        }
        val server = response.firstHeader("server").orEmpty()
        if (!server.contains("cloudflare", ignoreCase = true)) {
            return ProbeValidationResult(false, reason = "missing cloudflare server header")
        }
        val cfRay = response.firstHeader("cf-ray").orEmpty()
        if (cfRay.isBlank()) {
            return ProbeValidationResult(false, reason = "missing cf-ray")
        }

        val expectedSub = expectedHeaderSubstr.trim()
        if (expectedSub.isNotEmpty()) {
            val joined = response.allHeaderValuesJoined()
            if (!joined.contains(expectedSub, ignoreCase = true)) {
                return ProbeValidationResult(false, reason = "expected header keyword not found")
            }
        }

        val colo = extractColoFromCfRay(cfRay)
        return ProbeValidationResult(true, colo = colo)
    }

    fun extractColoFromCfRay(cfRay: String): String {
        val m = CF_RAY_COLO_REGEX.find(cfRay.trim()) ?: return ""
        return m.groupValues[1].uppercase()
    }

    /**
     * Computes RFC 6455 Sec-WebSocket-Accept from Sec-WebSocket-Key.
     */
    fun computeWebSocketAccept(secWebSocketKey: String): String {
        val sha1 = MessageDigest.getInstance("SHA-1")
        val digest = sha1.digest((secWebSocketKey.trim() + WS_MAGIC_GUID).toByteArray(Charsets.US_ASCII))
        return Base64.getEncoder().encodeToString(digest)
    }

    /**
     * Validates RFC 6455 WebSocket upgrade response (101 + exact Sec-WebSocket-Accept + Cloudflare header).
     */
    fun validateWebSocketHandshake(response: HttpResponseData, sentKey: String): Boolean {
        if (response.statusCode != 101) return false
        val server = response.firstHeader("server").orEmpty()
        val cfRay = response.firstHeader("cf-ray").orEmpty()
        val hasCloudflare = server.contains("cloudflare", ignoreCase = true) || cfRay.isNotBlank()
        if (!hasCloudflare) return false

        val accept = response.firstHeader("sec-websocket-accept")?.trim().orEmpty()
        if (accept.isEmpty()) return false
        val expectedAccept = computeWebSocketAccept(sentKey)
        return accept == expectedAccept
    }

    /**
     * Parses https://my.ippure.com/v1/info JSON and flags self-exit false positives immediately.
     */
    fun parseIppureInfo(jsonText: String, selfPublicIp: String?): IppureInfo? {
        val trimmed = jsonText.trim()
        val jsonStart = trimmed.indexOf('{')
        val jsonEnd = trimmed.lastIndexOf('}')
        if (jsonStart < 0 || jsonEnd <= jsonStart) return null
        val obj = MiniJson.parseObject(trimmed.substring(jsonStart, jsonEnd + 1)) ?: return null

        val exitIp = obj.stringOrNull("ip", "query")?.trim().orEmpty()
        if (exitIp.isEmpty()) return null

        val fraudScore = obj.intOrNull("fraudScore", "fraud_score", "riskScore") ?: -1
        val isResidential = obj.booleanOrNull("isResidential", "is_residential") ?: false
        val isBroadcast = obj.booleanOrNull("isBroadcast", "is_broadcast") ?: false
        val realCountry = obj.stringOrNull("countryCode", "country_code", "country")
            ?.trim()?.uppercase().orEmpty()
        val asn = obj.intOrNull("asn") ?: 0
        val org = obj.stringOrNull("asOrganization", "as_organization", "org", "isp")?.trim().orEmpty()

        val selfIpClean = selfPublicIp?.trim().orEmpty()
        val isSelfExit = selfIpClean.isNotEmpty() && exitIp.equals(selfIpClean, ignoreCase = true)

        return IppureInfo(
            exitIp = exitIp,
            fraudScore = fraudScore,
            isResidential = isResidential,
            isBroadcast = isBroadcast,
            realCountry = realCountry,
            asn = asn,
            org = org,
            isSelfExit = isSelfExit
        )
    }

    /**
     * Parses one-click JSON configuration payload for Settings import.
     * Supports {"workerUrl":"...","token":"...","sniHost":"...","probePath":"...","expectStatus":302,"expectHeader":"..."}.
     */
    fun parseImportConfigJson(jsonText: String): ImportConfigResult? {
        val obj = MiniJson.parseObject(jsonText.trim()) ?: return null
        val workerUrl = obj.stringOrNull("workerUrl", "worker_url", "url")?.trim()?.takeIf { it.isNotEmpty() }
        val token = obj.stringOrNull("token", "ingestToken", "bearerToken", "authToken")?.trim()?.takeIf { it.isNotEmpty() }
        val sniHost = obj.stringOrNull("sniHost", "sni_host", "sni")?.trim()?.takeIf { it.isNotEmpty() }
        val rawProbePath = obj.stringOrNull("probePath", "probe_path", "path")?.trim()?.takeIf { it.isNotEmpty() }
        val probePath = rawProbePath?.let { if (it.startsWith("/")) it else "/$it" }
        val expectStatus = obj.intOrNull("expectStatus", "expect_status", "status")?.takeIf { it in 100..599 }
        val expectHeader = obj.stringOrNull("expectHeader", "expect_header", "header")
        val includeCfOfficial = obj.booleanOrNull("includeCfOfficial", "include_cf_official")
        val maxTlsMs = obj.intOrNull("maxTlsMs", "max_tls_ms", "maxRttMs", "max_rtt_ms")
            ?.let { normalizeMaxTlsMs(it) }
        val rawProxyCheckKey = when {
            obj.containsKey("proxyCheckKey") -> (obj["proxyCheckKey"] as? String)?.trim()
            obj.containsKey("proxycheck_key") -> (obj["proxycheck_key"] as? String)?.trim()
            obj.containsKey("proxycheckApiKey") -> (obj["proxycheckApiKey"] as? String)?.trim()
            obj.containsKey("proxycheck_api_key") -> (obj["proxycheck_api_key"] as? String)?.trim()
            else -> null
        }
        val onlyCleanUpload = obj.booleanOrNull("onlyCleanUpload", "only_clean_upload")
        val maxUploadRisk = obj.intOrNull("maxUploadRisk", "max_upload_risk", "maxCleanRisk", "max_clean_risk")
            ?.let { normalizeMaxUploadRisk(it) }
        val strictRegionMatch = obj.booleanOrNull("strictRegionMatch", "strict_region_match")

        if (workerUrl == null && token == null && sniHost == null && probePath == null &&
            expectStatus == null && expectHeader == null && includeCfOfficial == null &&
            maxTlsMs == null && rawProxyCheckKey == null && onlyCleanUpload == null &&
            maxUploadRisk == null && strictRegionMatch == null
        ) {
            return null
        }

        // Strict HTTPS URI & CRLF / control-character injection checks
        if (workerUrl != null && !isSafeWorkerUrl(workerUrl)) return null
        if (token != null && !isSafeBearerToken(token)) return null
        if (rawProxyCheckKey != null && rawProxyCheckKey.isNotEmpty() && !isSafeBearerToken(rawProxyCheckKey)) return null
        if (sniHost != null && !isSafeSniHost(sniHost)) return null
        if (probePath != null && !isSafeProbePath(probePath)) return null
        if (expectHeader != null && expectHeader.any { it.code < 0x20 || it.code == 0x7F }) return null

        return ImportConfigResult(
            workerUrl = workerUrl?.trimEnd('/'),
            token = token,
            sniHost = sniHost,
            probePath = probePath,
            expectStatus = expectStatus,
            expectHeader = expectHeader?.trim(),
            includeCfOfficial = includeCfOfficial,
            maxTlsMs = maxTlsMs,
            proxyCheckKey = rawProxyCheckKey,
            onlyCleanUpload = onlyCleanUpload,
            maxUploadRisk = maxUploadRisk,
            strictRegionMatch = strictRegionMatch
        )
    }

    /**
     * Real-time display sort (prevents IPv6 exit fake R00 and slow nodes from displacing clean IPv4):
     * 1) Non-self-exit before blocked self-exit
     * 2) Fast nodes (<= maxTlsMs) before slow nodes (> maxTlsMs)
     * 3) Exit tier:
     *    0 = True residential (IPv4/direct exit)
     *    1 = True residential (IPv6 exit)
     *    2 = Pure IPv4 direct-exit datacenter
     *    3 = IPv6 / dual-stack datacenter
     *    4 = Unknown-exit datacenter (e.g. IPPure timeout / R--)
     *    5 = Broadcast residential
     *    6 = Cloudflare official Anycast
     * 4) Lower fraudScore first (unknown -1 ranked after scored hits)
     * 5) Lower TLS latency first
     */
    fun sortHits(
        hits: List<HitResult>,
        maxTlsMs: Int = DEFAULT_MAX_TLS_MS
    ): List<HitResult> {
        return hits.sortedWith(
            compareBy<HitResult>(
                {
                    when {
                        it.isSelfExit -> 2
                        it.cfShieldBlocked -> 1
                        else -> 0
                    }
                },
                { if (it.isSlow(maxTlsMs)) 1 else 0 },
                {
                    when {
                        it.isCfOfficial -> 6
                        it.isTrueResidential && !it.isIpv6Exit -> 0
                        it.isTrueResidential -> 1
                        !it.isResidential && it.isDirectIpv4Exit -> 2
                        !it.isResidential && it.isIpv6Exit -> 3
                        !it.isResidential -> 4
                        else -> 5
                    }
                },
                { if (it.fraudScore in 0..100) it.fraudScore else 101 },
                { it.tlsMs },
                { it.endpoint }
            )
        )
    }

    /**
     * Filters hits eligible for Worker upload / export and returns exact drop counts per reason.
     * - ALWAYS blocks port 80, self-exit false positives, and official Cloudflare Anycast IPs
     * - Enforces maxTlsMs latency gate when maxTlsMs > 0
     * - Optional clean filter: fraudScore in 0..maxCleanRisk (default 30, separates unknown R-- from high-risk)
     * - Optional true-residential filter: isResidential && !isBroadcast
     */
    fun filterHitsWithStats(
        hits: List<HitResult>,
        onlyClean: Boolean,
        onlyResidential: Boolean,
        maxTlsMs: Int = DEFAULT_MAX_TLS_MS,
        inPoolIps: Set<String> = emptySet(),
        maxCleanRisk: Int = DEFAULT_MAX_UPLOAD_RISK,
        alreadySorted: Boolean = false
    ): UploadFilterResult {
        val riskCap = normalizeMaxUploadRisk(maxCleanRisk)
        val sorted = if (alreadySorted) hits else sortHits(hits, maxTlsMs)
        val eligible = ArrayList<HitResult>(sorted.size)
        var skippedPort80 = 0
        var skippedSelfExit = 0
        var skippedCfShield = 0
        var skippedCfOfficial = 0
        var skippedSlow = 0
        var skippedUnknownRisk = 0
        var skippedHighRisk = 0
        var skippedNonResidential = 0
        var skippedInPool = 0
        var ipv6Eligible = 0

        for (hit in sorted) {
            when {
                hit.port == 80 -> skippedPort80++
                hit.isSelfExit -> skippedSelfExit++
                hit.cfShieldBlocked -> skippedCfShield++
                hit.isCfOfficial -> skippedCfOfficial++
                hit.isSlow(maxTlsMs) -> skippedSlow++
                onlyClean && hit.fraudScore !in 0..100 -> skippedUnknownRisk++
                onlyClean && hit.fraudScore > riskCap -> skippedHighRisk++
                onlyResidential && !hit.isTrueResidential -> skippedNonResidential++
                inPoolIps.isNotEmpty() && hit.ip in inPoolIps -> skippedInPool++
                else -> {
                    eligible.add(hit)
                    if (hit.isIpv6Exit) ipv6Eligible++
                }
            }
        }

        return UploadFilterResult(
            eligible = eligible,
            totalInput = hits.size,
            skippedPort80 = skippedPort80,
            skippedSelfExit = skippedSelfExit,
            skippedCfShield = skippedCfShield,
            skippedCfOfficial = skippedCfOfficial,
            skippedSlow = skippedSlow,
            skippedUnknownRisk = skippedUnknownRisk,
            skippedHighRisk = skippedHighRisk,
            skippedNonResidential = skippedNonResidential,
            skippedInPool = skippedInPool,
            ipv6EligibleCount = ipv6Eligible
        )
    }

    /**
     * Filters hits eligible for Worker upload:
     * - ALWAYS blocks port 80, self-exit false positives, and official Cloudflare Anycast IPs
     * - Enforces maxTlsMs latency gate when maxTlsMs > 0
     * - Optional clean filter: fraudScore in 0..maxCleanRisk (default 30)
     * - Optional true-residential filter: isResidential && !isBroadcast
     */
    fun filterHitsForUpload(
        hits: List<HitResult>,
        onlyClean: Boolean,
        onlyResidential: Boolean,
        maxTlsMs: Int = DEFAULT_MAX_TLS_MS,
        maxCleanRisk: Int = DEFAULT_MAX_UPLOAD_RISK
    ): List<HitResult> = filterHitsWithStats(
        hits = hits,
        onlyClean = onlyClean,
        onlyResidential = onlyResidential,
        maxTlsMs = maxTlsMs,
        maxCleanRisk = maxCleanRisk
    ).eligible

    /**
     * Formats a hit line for extra.txt / Worker ingest: ip:port#cc=XX
     * Skips reserved/non-country codes (XX/ZZ/T1/A1/A2/O1).
     */
    fun formatExtraTxtLine(hit: HitResult): String {
        val cc = hit.realCountry.trim().uppercase()
        return if (ISO_COUNTRY_REGEX.matches(cc) && cc !in RESERVED_COUNTRY_CODES) {
            "${hit.ip}:${hit.port}#cc=$cc"
        } else {
            "${hit.ip}:${hit.port}"
        }
    }

    /**
     * Formats a hit line with human-readable remark metadata.
     */
    fun formatDetailedLine(hit: HitResult, maxTlsMs: Int = DEFAULT_MAX_TLS_MS): String {
        val cc = hit.realCountry.trim().uppercase().ifEmpty { hit.colo.ifEmpty { "XX" } }
        val kind = when {
            hit.isSelfExit -> "SELF"
            hit.cfShieldBlocked -> "CFBLOCK"
            hit.isCfOfficial -> "CF"
            hit.isTrueResidential -> "RES"
            hit.isResidential -> "BCAST"
            else -> "DC"
        }
        val risk = if (hit.fraudScore in 0..100) "R${hit.fraudScore.toString().padStart(2, '0')}" else "R--"
        val family = when {
            hit.isIpv6Exit -> "_IPv6"
            hit.isDirectIpv4Exit -> "_IPv4"
            else -> ""
        }
        val ws = if (hit.wsOk) "_WS" else ""
        val slow = if (hit.isSlow(maxTlsMs)) "_SLOW" else ""
        return "${hit.ip}:${hit.port}#${cc}_${kind}_${risk}${family}${ws}${slow}_${hit.tlsMs}ms"
    }
}
