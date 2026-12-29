package io.github.cfedgescanner.net

import io.github.cfedgescanner.core.IpFilter
import io.github.cfedgescanner.core.MiniJson
import io.github.cfedgescanner.core.MiniJson.arrayOrNull
import io.github.cfedgescanner.core.MiniJson.objectOrNull
import io.github.cfedgescanner.core.MiniJson.stringOrNull
import io.github.cfedgescanner.data.ScannerDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Fetches announced IPv4 prefixes for ASNs using RIPEstat as primary source and
 * HackerTarget as fallback (with process-wide atomic circuit breaker on quota exceeded),
 * backed by a 7-day SQLite cache.
 * ASN 公告前缀获取客户端：RIPEstat 主源 + HackerTarget 备源（含进程级熔断）+ 7 天 SQLite 缓存。
 */
class AsnPrefixClient(private val database: ScannerDatabase) {

    suspend fun getPrefixesForAsns(
        asns: List<Int>,
        onProgress: ((completed: Int, total: Int, asn: Int) -> Unit)? = null
    ): List<String> = withContext(Dispatchers.IO) {
        val result = LinkedHashSet<String>()
        val uniqueAsns = asns.filter { it > 0 }.distinct()
        uniqueAsns.forEachIndexed { idx, asn ->
            val prefixes = getPrefixesForAsn(asn)
            result.addAll(prefixes)
            onProgress?.invoke(idx + 1, uniqueAsns.size, asn)
        }
        result.toList()
    }

    suspend fun getPrefixesForAsn(asn: Int): List<String> = withContext(Dispatchers.IO) {
        if (asn <= 0) return@withContext emptyList()

        // 1. Check 7-day SQLite cache
        database.getCachedAsnPrefixes(asn)?.let { cached ->
            if (cached.isNotEmpty()) return@withContext cached
        }

        // 2. Primary source: RIPEstat
        val fromRipe = fetchFromRipeStat(asn)
        if (!fromRipe.isNullOrEmpty()) {
            database.putCachedAsnPrefixes(asn, fromRipe)
            return@withContext fromRipe
        }

        // 3. Fallback source: HackerTarget (skip if circuit breaker tripped)
        if (!hackertargetTripped.get()) {
            val fromHt = fetchFromHackerTarget(asn)
            if (!fromHt.isNullOrEmpty()) {
                database.putCachedAsnPrefixes(asn, fromHt)
                return@withContext fromHt
            }
        }

        emptyList()
    }

    private suspend fun fetchFromRipeStat(asn: Int): List<String>? {
        val url = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn"
        val body = httpGetText(url) ?: return null
        return parseRipeStatPrefixes(body)
    }

    private suspend fun fetchFromHackerTarget(asn: Int): List<String>? {
        val url = "https://api.hackertarget.com/aslookup/?q=AS$asn"
        val body = httpGetText(url) ?: return null
        if (body.contains("api count exceeded", ignoreCase = true)) {
            hackertargetTripped.set(true)
            return null
        }
        return parseHackerTargetPrefixes(body)
    }

    private suspend fun httpGetText(urlStr: String): String? {
        val connRef = AtomicReference<HttpURLConnection?>(null)
        val job = currentCoroutineContext()[kotlinx.coroutines.Job]
        val cancelHandle = job?.invokeOnCompletion {
            runCatching { connRef.get()?.disconnect() }
        }
        return try {
            val connection = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = TIMEOUT_MS
                readTimeout = TIMEOUT_MS
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "CFEdgeScanner/1.0")
                setRequestProperty("Accept", "application/json, text/plain")
            }
            connRef.set(connection)
            val code = connection.responseCode
            if (code !in 200..299) {
                runCatching { connection.errorStream?.close() }
                return null
            }
            connection.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8192)
                var total = 0
                while (total < MAX_RESPONSE_BYTES) {
                    val toRead = minOf(buf.size, MAX_RESPONSE_BYTES - total)
                    val n = input.read(buf, 0, toRead)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    total += n
                }
                out.toString(Charsets.UTF_8.name())
            }
        } catch (_: Throwable) {
            null
        } finally {
            cancelHandle?.dispose()
            runCatching { connRef.getAndSet(null)?.disconnect() }
        }
    }

    companion object {
        private const val TIMEOUT_MS = 8000
        private const val MAX_RESPONSE_BYTES = 2 * 1024 * 1024

        /** Process-wide atomic circuit breaker for HackerTarget daily quota exhaustion. */
        val hackertargetTripped = AtomicBoolean(false)

        @Suppress("UNCHECKED_CAST")
        fun parseRipeStatPrefixes(jsonText: String): List<String> {
            val root = MiniJson.parseObject(jsonText) ?: return emptyList()
            val data = root.objectOrNull("data") ?: return emptyList()
            val prefixes = data.arrayOrNull("prefixes") ?: return emptyList()
            val result = LinkedHashSet<String>()
            for (entry in prefixes) {
                val obj = entry as? Map<String, Any?> ?: continue
                val raw = obj.stringOrNull("prefix")?.trim().orEmpty()
                if (raw.contains(':')) continue // IPv6 excluded
                val block = IpFilter.parseCidr(raw) ?: continue
                if (block.prefixLen in 8..32 && !IpFilter.isCompletelyExcluded(block)) {
                    result.add(block.toCanonicalString())
                }
            }
            return result.toList()
        }

        fun parseHackerTargetPrefixes(rawText: String): List<String> {
            val result = LinkedHashSet<String>()
            for (line in rawText.lineSequence()) {
                val cleaned = line.trim().trim('"', '\'')
                if (cleaned.isEmpty() || cleaned.contains(':')) continue
                // Skip header line or non-CIDR tokens
                val block = IpFilter.parseCidr(cleaned) ?: continue
                if (block.prefixLen in 8..32 && !IpFilter.isCompletelyExcluded(block)) {
                    result.add(block.toCanonicalString())
                }
            }
            return result.toList()
        }
    }
}
