package io.github.cfedgescanner.net

import android.content.Context
import io.github.cfedgescanner.core.IpFilter
import io.github.cfedgescanner.core.MiniJson
import io.github.cfedgescanner.core.MiniJson.longOrNull
import io.github.cfedgescanner.core.MiniJson.stringOrNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicReference

data class FeedCandidate(
    val ip: String,
    val port: Int,
    val cc: String
)

data class FeedSource(
    val urls: List<String>,
    val defaultCc: String = ""
)

/**
 * Fetches curated public active edge-proxy lists over HTTPS CDN (jsDelivr primary + GitHub raw fallback)
 * with a 12-hour atomic local file cache and strict size/timeout bounds.
 * 拉取公开活跃反代候选源（jsDelivr 优先 + GitHub raw 备源，12 小时原子文件缓存，限流 1 MB / 5s 超时）。
 */
class PublicFeedClient(context: Context) {

    private val cacheFile = File(context.applicationContext.filesDir, CACHE_FILE_NAME)
    private val cacheLock = Any()

    @Suppress("UNCHECKED_CAST")
    suspend fun getCandidatesForRegion(
        countryCodes: Set<String>,
        allowCfOfficial: Boolean = false
    ): List<FeedCandidate> = withContext(Dispatchers.IO) {
        val nowMs = System.currentTimeMillis()
        val cached = loadCache(nowMs)
        val entries = if (cached != null) {
            cached
        } else {
            val fetched = fetchAllSources(countryCodes)
            if (fetched.isNotEmpty()) {
                saveCache(fetched, nowMs)
                fetched
            } else {
                // Fall back to stale cache if offline/rate-limited
                loadCache(nowMs, ignoreTtl = true).orEmpty()
            }
        }

        val upperTargets = countryCodes.map { it.uppercase() }.toSet()
        val seen = LinkedHashSet<String>()
        val result = ArrayList<FeedCandidate>()
        for (c in entries) {
            if (!IpFilter.isScannableIp(c.ip, allowCfOfficial)) continue
            val match = upperTargets.isEmpty() || c.cc in upperTargets || c.cc == "ANY"
            if (!match) continue
            val key = "${c.ip}:${c.port}:${c.cc}"
            if (seen.add(key)) {
                result.add(c)
            }
        }
        result
    }

    /**
     * Returns all cached public-feed IPv4 strings regardless of TTL so discovered hits can be
     * accurately classified as brand-new discoveries vs. already-known feed nodes.
     */
    fun getCachedFeedIpsSet(): Set<String> {
        val entries = loadCache(System.currentTimeMillis(), ignoreTtl = true).orEmpty()
        return entries.mapTo(HashSet(entries.size * 2)) { it.ip }
    }

    private fun fetchAllSources(countryCodes: Set<String>): List<FeedCandidate> {
        val sources = ArrayList<FeedSource>()
        // Per-country compact lists from wanwushequ/ProxyIP
        val perCountryCodes = countryCodes.filter { it in SUPPORTED_COUNTRY_FILES }.ifEmpty {
            SUPPORTED_COUNTRY_FILES.toList()
        }
        for (cc in perCountryCodes) {
            sources.add(
                FeedSource(
                    urls = listOf(
                        "https://cdn.jsdelivr.net/gh/wanwushequ/ProxyIP@main/$cc.txt",
                        "https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/$cc.txt"
                    ),
                    defaultCc = cc
                )
            )
        }
        sources.addAll(GLOBAL_SOURCES)

        val merged = LinkedHashMap<String, FeedCandidate>()
        for (src in sources) {
            val body = fetchFirstAvailable(src.urls) ?: continue
            val parsed = parseFeedLines(body, src.defaultCc)
            for (item in parsed) {
                val key = "${item.ip}:${item.port}:${item.cc}"
                merged.putIfAbsent(key, item)
            }
        }
        return merged.values.toList()
    }

    private fun fetchFirstAvailable(urls: List<String>): String? {
        for (u in urls) {
            if (!u.startsWith("https://")) continue
            val text = httpGetBounded(u)
            if (!text.isNullOrBlank()) return text
        }
        return null
    }

    private fun httpGetBounded(urlStr: String): String? {
        val connRef = AtomicReference<HttpURLConnection?>(null)
        return try {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = false
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("User-Agent", "CFEdgeScanner/1.1")
                setRequestProperty("Accept", "text/plain,*/*")
            }
            connRef.set(conn)
            val code = conn.responseCode
            if (code !in 200..299) {
                runCatching { conn.errorStream?.close() }
                return null
            }
            conn.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                var total = 0
                while (total < MAX_FEED_BYTES) {
                    val n = input.read(buf, 0, minOf(buf.size, MAX_FEED_BYTES - total))
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    total += n
                }
                out.toString(Charsets.UTF_8.name())
            }
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { connRef.getAndSet(null)?.disconnect() }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun loadCache(nowMs: Long, ignoreTtl: Boolean = false): List<FeedCandidate>? {
        synchronized(cacheLock) {
            if (!cacheFile.isFile) return null
            return try {
                val raw = cacheFile.readText(Charsets.UTF_8)
                val obj = MiniJson.parseObject(raw) ?: return null
                val updatedAt = obj.longOrNull("updated_at") ?: 0L
                if (!ignoreTtl && (nowMs - updatedAt) > CACHE_TTL_MS) return null
                val items = obj["items"] as? List<*> ?: return null
                val out = ArrayList<FeedCandidate>(items.size)
                for (it in items) {
                    val row = it as? Map<String, Any?> ?: continue
                    val ip = row.stringOrNull("ip") ?: continue
                    val port = (row["port"] as? Number)?.toInt() ?: 443
                    val cc = row.stringOrNull("cc")?.uppercase().orEmpty().ifEmpty { "ANY" }
                    if (port in 1..65535 && IpFilter.isValidIpv4(ip)) {
                        out.add(FeedCandidate(ip, port, cc))
                    }
                }
                out.takeIf { it.isNotEmpty() }
            } catch (_: Throwable) {
                null
            }
        }
    }

    private fun saveCache(entries: List<FeedCandidate>, nowMs: Long) {
        synchronized(cacheLock) {
            try {
                // Store compact TSV lines wrapped in JSON for speed and small footprint
                val payload = mapOf(
                    "updated_at" to nowMs,
                    "items" to entries.take(MAX_CACHE_ENTRIES).map {
                        mapOf("ip" to it.ip, "port" to it.port, "cc" to it.cc)
                    }
                )
                val encoded = MiniJson.encode(payload)
                val tmp = File(cacheFile.parentFile, "$CACHE_FILE_NAME.tmp")
                tmp.writeText(encoded, Charsets.UTF_8)
                if (!tmp.renameTo(cacheFile)) {
                    cacheFile.writeText(encoded, Charsets.UTF_8)
                    tmp.delete()
                }
            } catch (_: Throwable) {
                // Cache write failure is non-fatal
            }
        }
    }

    companion object {
        private const val CACHE_FILE_NAME = "public_feeds_cache_v2.json"
        private const val CACHE_TTL_MS = 12L * 3600L * 1000L
        private const val CONNECT_TIMEOUT_MS = 5000
        private const val READ_TIMEOUT_MS = 5000
        private const val MAX_FEED_BYTES = 1024 * 1024
        private const val MAX_CACHE_ENTRIES = 12000

        private val SUPPORTED_COUNTRY_FILES = setOf(
            "SG", "HK", "JP", "US", "KR", "TW", "DE", "NL", "GB", "FR"
        )

        private val GLOBAL_SOURCES = listOf(
            FeedSource(
                urls = listOf(
                    "https://ipdb.api.030101.xyz/?type=bestproxy&country=true"
                )
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/vfarid/cf-clean-ips@main/list.txt",
                    "https://raw.githubusercontent.com/vfarid/cf-clean-ips/main/list.txt"
                ),
                defaultCc = "ANY"
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/CB-X2-Jun/cf-proxyip-lists@main/proxyip.txt",
                    "https://raw.githubusercontent.com/CB-X2-Jun/cf-proxyip-lists/main/proxyip.txt"
                )
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/Wwuyi123/CF-Proxyip@main/ips_with_country/allowed_ips_with_country.txt",
                    "https://raw.githubusercontent.com/Wwuyi123/CF-Proxyip/main/ips_with_country/allowed_ips_with_country.txt"
                )
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/wanwushequ/cfyxip@main/cmliu/all.txt",
                    "https://raw.githubusercontent.com/wanwushequ/cfyxip/main/cmliu/all.txt"
                )
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/ymyuuu/IPDB@main/BestProxy/proxy.txt",
                    "https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestProxy/proxy.txt"
                ),
                defaultCc = "ANY"
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/YiMing918/ym-cfip@main/data/relay.txt",
                    "https://raw.githubusercontent.com/YiMing918/ym-cfip/main/data/relay.txt"
                )
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/hoooou/edgetunnel-proxyip@main/proxyip/tr.json",
                    "https://raw.githubusercontent.com/hoooou/edgetunnel-proxyip/main/proxyip/tr.json"
                ),
                defaultCc = "TR"
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/hoooou/edgetunnel-proxyip@main/proxyip/res.json",
                    "https://raw.githubusercontent.com/hoooou/edgetunnel-proxyip/main/proxyip/res.json"
                )
            ),
            FeedSource(
                urls = listOf(
                    "https://cdn.jsdelivr.net/gh/hoooou/edgetunnel-proxyip@main/proxyip/apac.json",
                    "https://raw.githubusercontent.com/hoooou/edgetunnel-proxyip/main/proxyip/apac.json"
                )
            )
        )

        private val PRIORITY_GLOBAL_CCS = listOf(
            "HK", "JP", "SG", "TW", "KR", "PH", "TR", "VN", "TH", "MY",
            "ID", "IN", "AU", "NZ", "CA", "BR", "AR", "CL", "MX", "ZA", "AE"
        )

        private val IP_PORT_RE = Regex("^(\\d{1,3}(?:\\.\\d{1,3}){3})(?::(\\d{1,5}))?")
        private val CC_COLON_RE = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}:\\d{1,5}:([A-Za-z]{2})\\b")
        private val CC_HASH_PREFIX_RE = Regex("#([A-Za-z]{2})(?:\\d|\\s|\\[|\\||[^A-Za-z]|$)")
        private val CC_PIPE_RE = Regex("\\|\\s*[^|]*?\\b([A-Z]{2})\\s*(?:\\||$)")
        private val RESERVED_CC = setOf("CM", "CF", "XX", "ZZ", "T1", "A1", "A2", "O1", "KP")

        /**
         * Pure parser supporting multiple community ProxyIP text formats and hoooou JSON feeds:
         * - `1.2.3.4` / `1.2.3.4:443` / `1.2.3.4:443:JP` / `1.2.3.4#HK香港`
         * - `{"country":"TR","results":[{"proxyip":"201.50.115.20"},...]}`
         */
        fun parseFeedLines(text: String, defaultCc: String = ""): List<FeedCandidate> {
            val out = ArrayList<FeedCandidate>()
            val fallbackCc = defaultCc.trim().uppercase().ifEmpty { "ANY" }
            val trimmed = text.trimStart()
            if (trimmed.startsWith("{")) {
                val root = MiniJson.parseObject(trimmed) ?: return out
                val rawTopCc = root.stringOrNull("country")?.trim()?.uppercase().orEmpty()
                if (rawTopCc == "KP") return out
                val topCc = rawTopCc.takeIf { it.length == 2 && it !in RESERVED_CC } ?: fallbackCc
                val results = root["results"] as? List<*> ?: return out
                for (item in results) {
                    val row = item as? Map<*, *> ?: continue
                    val rawEp = (row["proxyip"] as? String)?.trim().orEmpty()
                    if (rawEp.isEmpty()) continue
                    val m = IP_PORT_RE.find(rawEp) ?: continue
                    val ip = m.groupValues[1]
                    if (!IpFilter.isValidIpv4(ip)) continue
                    val port = m.groupValues.getOrNull(2)?.toIntOrNull() ?: 443
                    if (port !in 1..65535 || port == 80) continue
                    val rawItemCc = (row["country"] as? String)?.trim()?.uppercase().orEmpty()
                    if (rawItemCc == "KP") continue
                    val itemCc = rawItemCc.takeIf { it.length == 2 && it !in RESERVED_CC } ?: topCc
                    if (itemCc == "KP") continue
                    out.add(FeedCandidate(ip = ip, port = port, cc = itemCc))
                }
                return out
            }

            for (raw in text.lineSequence()) {
                val line = raw.trim()
                if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
                val m = IP_PORT_RE.find(line) ?: continue
                val ip = m.groupValues[1]
                if (!IpFilter.isValidIpv4(ip)) continue
                val port = m.groupValues.getOrNull(2)?.toIntOrNull() ?: 443
                if (port !in 1..65535 || port == 80) continue

                val cc = extractCountryCode(line, fallbackCc)
                if (cc == "KP" || isExplicitKpLine(line)) continue
                out.add(FeedCandidate(ip = ip, port = port, cc = cc))
            }
            return out
        }

        private fun isExplicitKpLine(line: String): Boolean {
            CC_COLON_RE.find(line)?.let { if (it.groupValues[1].equals("KP", ignoreCase = true)) return true }
            CC_PIPE_RE.find(line)?.let { if (it.groupValues[1].equals("KP", ignoreCase = true)) return true }
            CC_HASH_PREFIX_RE.find(line)?.let { if (it.groupValues[1].equals("KP", ignoreCase = true)) return true }
            return false
        }

        /**
         * Interleaves candidates round-robin by country so rare/low-price countries
         * appear alongside major regions instead of being drowned out by US/EU volume.
         */
        fun interleaveByCountry(candidates: List<FeedCandidate>): List<FeedCandidate> {
            val byCc = LinkedHashMap<String, MutableList<FeedCandidate>>()
            val anyList = ArrayList<FeedCandidate>()
            for (c in candidates) {
                val cc = c.cc.uppercase()
                if (cc == "KP") continue
                if (cc == "ANY" || cc.length != 2) {
                    anyList.add(c)
                } else {
                    byCc.getOrPut(cc) { ArrayList() }.add(c)
                }
            }

            val orderedCcs = ArrayList<String>(byCc.size)
            for (p in PRIORITY_GLOBAL_CCS) {
                if (byCc.containsKey(p)) orderedCcs.add(p)
            }
            for (k in byCc.keys) {
                if (k !in PRIORITY_GLOBAL_CCS) orderedCcs.add(k)
            }

            val out = ArrayList<FeedCandidate>(candidates.size)
            var idx = 0
            var progressed = true
            while (progressed) {
                progressed = false
                for (cc in orderedCcs) {
                    val bucket = byCc[cc] ?: continue
                    if (idx < bucket.size) {
                        progressed = true
                        out.add(bucket[idx])
                    }
                }
                idx++
            }
            out.addAll(anyList.take(60))
            return out
        }

        private fun extractCountryCode(line: String, fallbackCc: String): String {
            CC_COLON_RE.find(line)?.let { m ->
                val c = m.groupValues[1].uppercase()
                if (c !in RESERVED_CC) return c
            }
            CC_PIPE_RE.find(line)?.let { m ->
                val c = m.groupValues[1].uppercase()
                if (c !in RESERVED_CC) return c
            }
            CC_HASH_PREFIX_RE.find(line)?.let { m ->
                val c = m.groupValues[1].uppercase()
                if (c !in RESERVED_CC) return c
            }
            return fallbackCc
        }
    }
}
