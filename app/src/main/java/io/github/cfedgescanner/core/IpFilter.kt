package io.github.cfedgescanner.core

import io.github.cfedgescanner.model.CandidateEndpoint
import io.github.cfedgescanner.model.ParsedCustomTargets

/**
 * Pure IPv4 CIDR block representation.
 * 纯 IPv4 CIDR 网段表示。
 */
data class CidrBlock(
    val network: Long,
    val prefixLen: Int
) {
    val mask: Long = if (prefixLen == 0) 0L else (0xFFFFFFFFL shl (32 - prefixLen)) and 0xFFFFFFFFL
    val broadcast: Long = network or (mask.inv() and 0xFFFFFFFFL)
    val addressCount: Long = 1L shl (32 - prefixLen)

    fun contains(ipLong: Long): Boolean = (ipLong and mask) == network

    fun overlaps(other: CidrBlock): Boolean =
        this.contains(other.network) || other.contains(this.network)

    fun toCanonicalString(): String = "${IpFilter.longToIpv4(network)}/$prefixLen"
}

/**
 * Strict IPv4 validation, exclusion rules (non-public, all 15 Cloudflare IPv4 CIDRs,
 * 25 public DNS servers), custom target parsing, and port round-robin ordering.
 * 严格 IPv4 校验与过滤规则（排除全部非公网段、全部 15 个 Cloudflare 官方 IPv4 段及 25 个公共 DNS）。
 */
object IpFilter {

    /**
     * All non-public / reserved IPv4 ranges.
     */
    val NON_PUBLIC_CIDR_STRINGS: List<String> = listOf(
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4"
    )

    /**
     * All 15 official Cloudflare IPv4 CIDRs (https://www.cloudflare.com/ips-v4).
     */
    val CLOUDFLARE_IPV4_CIDR_STRINGS: List<String> = listOf(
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
        "131.0.72.0/22"
    )

    /**
     * Well-known public DNS resolver IPv4 addresses hard-excluded from scanning
     * (superset covering all 25 Worker public DNS resolvers).
     */
    val PUBLIC_DNS_IPS: Set<String> = linkedSetOf(
        // Cloudflare (6)
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        // Google (2)
        "8.8.8.8", "8.8.4.4",
        // Quad9 (2)
        "9.9.9.9", "149.112.112.112",
        // OpenDNS (2)
        "208.67.222.222", "208.67.220.220",
        // AdGuard (2)
        "94.140.14.14", "94.140.15.15",
        // AliDNS (2)
        "223.5.5.5", "223.6.6.6",
        // DNSPod / Tencent (2)
        "119.29.29.29", "182.254.116.116",
        // 114DNS (2)
        "114.114.114.114", "114.114.115.115",
        // Baidu / CNNIC / OneDNS / CleanBrowsing / Comodo (5)
        "180.76.76.76", "1.2.4.8", "117.50.10.10", "185.228.168.9", "8.26.56.26",
        // Level3 / ControlD / Worker alignment (5)
        "2.2.2.2", "4.2.2.1", "4.2.2.2", "76.76.2.0", "76.76.10.0"
    )

    val NON_PUBLIC_CIDRS: List<CidrBlock> = NON_PUBLIC_CIDR_STRINGS.mapNotNull(::parseCidr)
    val CLOUDFLARE_CIDRS: List<CidrBlock> = CLOUDFLARE_IPV4_CIDR_STRINGS.mapNotNull(::parseCidr)
    private val PUBLIC_DNS_LONGS: Set<Long> = PUBLIC_DNS_IPS.mapNotNull(::parseIpv4ToLong).toSet()

    fun parseIpv4ToLong(ip: String): Long? {
        val trimmed = ip.trim()
        if (trimmed.length < 7 || trimmed.length > 15) return null
        val parts = trimmed.split('.')
        if (parts.size != 4) return null
        var acc = 0L
        for (part in parts) {
            if (part.isEmpty() || part.length > 3) return null
            if (part.length > 1 && part[0] == '0') return null
            for (ch in part) {
                if (ch !in '0'..'9') return null
            }
            val octet = part.toInt()
            if (octet !in 0..255) return null
            acc = (acc shl 8) or octet.toLong()
        }
        return acc
    }

    fun longToIpv4(value: Long): String {
        val a = (value ushr 24) and 0xFF
        val b = (value ushr 16) and 0xFF
        val c = (value ushr 8) and 0xFF
        val d = value and 0xFF
        return "$a.$b.$c.$d"
    }

    fun isValidIpv4(ip: String): Boolean = parseIpv4ToLong(ip) != null

    fun parseCidr(cidr: String): CidrBlock? {
        val trimmed = cidr.trim()
        val slash = trimmed.indexOf('/')
        if (slash <= 0 || slash == trimmed.lastIndex) return null
        val ipPart = trimmed.substring(0, slash)
        val prefixPart = trimmed.substring(slash + 1)
        val ipLong = parseIpv4ToLong(ipPart) ?: return null
        val prefixLen = prefixPart.toIntOrNull() ?: return null
        if (prefixLen !in 0..32) return null
        val mask = if (prefixLen == 0) 0L else (0xFFFFFFFFL shl (32 - prefixLen)) and 0xFFFFFFFFL
        return CidrBlock(ipLong and mask, prefixLen)
    }

    fun isNonPublic(ipLong: Long): Boolean = NON_PUBLIC_CIDRS.any { it.contains(ipLong) }

    fun isCloudflareOfficial(ipLong: Long): Boolean = CLOUDFLARE_CIDRS.any { it.contains(ipLong) }

    fun isCloudflareOfficial(ip: String): Boolean {
        val v = parseIpv4ToLong(ip) ?: return false
        return isCloudflareOfficial(v)
    }

    fun isPublicDns(ipLong: Long): Boolean = ipLong in PUBLIC_DNS_LONGS

    /**
     * Returns true iff IP is a valid scannable public IPv4 address.
     * Non-public ranges and public DNS resolvers are ALWAYS excluded.
     * Cloudflare official Anycast ranges are excluded unless [allowCfOfficial] is true.
     */
    fun isScannableIp(ipLong: Long, allowCfOfficial: Boolean = false): Boolean {
        if (isNonPublic(ipLong)) return false
        if (!allowCfOfficial && isCloudflareOfficial(ipLong)) return false
        if (isPublicDns(ipLong)) return false
        return true
    }

    fun isScannableIp(ip: String, allowCfOfficial: Boolean = false): Boolean {
        val v = parseIpv4ToLong(ip) ?: return false
        return isScannableIp(v, allowCfOfficial)
    }

    /**
     * Checks whether a whole CIDR is completely excluded (inside non-public ranges, or inside
     * Cloudflare official ranges when [allowCfOfficial] is false).
     */
    fun isCompletelyExcluded(block: CidrBlock, allowCfOfficial: Boolean = false): Boolean {
        val inNonPublic = NON_PUBLIC_CIDRS.any { it.prefixLen <= block.prefixLen && it.contains(block.network) }
        if (inNonPublic) return true
        if (!allowCfOfficial) {
            val inCf = CLOUDFLARE_CIDRS.any { it.prefixLen <= block.prefixLen && it.contains(block.network) }
            if (inCf) return true
        }
        return false
    }

    /**
     * Parses multi-line user input or imported .txt/.csv files supporting:
     * - ASN: AS3758 / as3758 / 3758
     * - CIDR: 118.200.0.0/16
     * - IP:port or IP: 1.2.3.4:8443#remark or CSV row "1.2.3.4,443,SG"
     */
    fun parseCustomTargets(
        raw: String,
        defaultPort: Int = 443,
        allowCfOfficial: Boolean = false
    ): ParsedCustomTargets {
        val asns = LinkedHashSet<Int>()
        val cidrs = LinkedHashSet<String>()
        val endpoints = LinkedHashMap<String, CandidateEndpoint>()

        val safeDefaultPort = if (defaultPort in 1..65535) defaultPort else 443

        for (rawLine in raw.lineSequence()) {
            val cleanedLine = rawLine.trim()
            if (cleanedLine.isEmpty()) continue
            if (cleanedLine.startsWith("#") || cleanedLine.startsWith("//")) continue

            // Strip trailing remark after '#' unless it's CSV with '#' later
            val beforeHash = cleanedLine.substringBefore('#').trim()
            if (beforeHash.isEmpty()) continue

            // Check CSV row starting with IPv4,port (e.g. "203.116.1.2,8443,SG" or "203.116.1.2,443")
            if (beforeHash.contains(',')) {
                val csvCols = beforeHash.split(',').map { it.trim().trim('"', '\'') }
                if (csvCols.isNotEmpty()) {
                    val firstCol = csvCols[0]
                    if (parseIpv4ToLong(firstCol) != null) {
                        val parsedPort = csvCols.getOrNull(1)?.toIntOrNull()?.takeIf { it in 1..65535 }
                            ?: safeDefaultPort
                        if (isScannableIp(firstCol, allowCfOfficial)) {
                            val ep = CandidateEndpoint(firstCol, parsedPort)
                            endpoints.putIfAbsent(ep.key, ep)
                        }
                        continue
                    }
                    // Also handle CSV header line like "ip,port,colo" gracefully by falling through token-by-token
                }
            }

            // Tokenize by whitespace, comma, or semicolon
            val tokens = beforeHash.split(Regex("[\\s,;]+"))
            for (rawToken in tokens) {
                val token = rawToken.trim().trim('"', '\'')
                if (token.isEmpty()) continue

                // 1) ASN with prefix ASxxxx
                if (token.length >= 3 && (token.startsWith("AS", ignoreCase = true))) {
                    val num = token.substring(2).toLongOrNull()
                    if (num != null && num in 1L..Int.MAX_VALUE.toLong()) {
                        asns.add(num.toInt())
                    }
                    continue
                }

                // 2) CIDR x.x.x.x/len
                if (token.contains('/')) {
                    val block = parseCidr(token)
                    if (block != null && block.prefixLen in 8..32 && !isCompletelyExcluded(block, allowCfOfficial)) {
                        cidrs.add(block.toCanonicalString())
                    }
                    continue
                }

                // 3) IP:port
                val colon = token.indexOf(':')
                if (colon > 0 && token.indexOf(':', colon + 1) == -1) {
                    val ipPart = token.substring(0, colon)
                    val portPart = token.substring(colon + 1).toIntOrNull()
                    if (portPart != null && portPart in 1..65535 && isScannableIp(ipPart, allowCfOfficial)) {
                        val ep = CandidateEndpoint(ipPart, portPart)
                        endpoints.putIfAbsent(ep.key, ep)
                    }
                    continue
                }

                // 4) Plain IPv4
                if (parseIpv4ToLong(token) != null) {
                    if (isScannableIp(token, allowCfOfficial)) {
                        val ep = CandidateEndpoint(token, safeDefaultPort)
                        endpoints.putIfAbsent(ep.key, ep)
                    }
                    continue
                }

                // 5) Plain integer ASN (avoid 0 or out-of-range)
                val bareAsn = token.toLongOrNull()
                if (bareAsn != null && bareAsn in 1L..Int.MAX_VALUE.toLong()) {
                    asns.add(bareAsn.toInt())
                }
            }
        }

        return ParsedCustomTargets(
            asns = asns.toList(),
            cidrs = cidrs.toList(),
            endpoints = endpoints.values.toList()
        )
    }

    /**
     * Orders candidate IPs across ports in round-robin rounds, always putting port 443 first
     * when present. Avoids hammering the same IP on multiple ports back-to-back.
     * 按端口轮扫排序（:443 始终首轮优先），避免短时间对同一 IP 连续撞击多端口。
     */
    fun orderByPortRoundRobin(
        ips: List<String>,
        ports: List<Int>,
        allowCfOfficial: Boolean = false
    ): List<CandidateEndpoint> {
        if (ips.isEmpty()) return emptyList()
        val distinctValidPorts = ports
            .filter { it in 1..65535 }
            .distinct()
            .ifEmpty { listOf(443) }
            .let { list ->
                if (443 in list) listOf(443) + list.filter { it != 443 } else list
            }

        val uniqueIps = LinkedHashSet<String>(ips.size)
        for (ip in ips) {
            if (isScannableIp(ip, allowCfOfficial)) {
                uniqueIps.add(ip)
            }
        }
        if (uniqueIps.isEmpty()) return emptyList()

        val result = ArrayList<CandidateEndpoint>(uniqueIps.size * distinctValidPorts.size)
        for (port in distinctValidPorts) {
            for (ip in uniqueIps) {
                result.add(CandidateEndpoint(ip = ip, port = port))
            }
        }
        return result
    }
}
