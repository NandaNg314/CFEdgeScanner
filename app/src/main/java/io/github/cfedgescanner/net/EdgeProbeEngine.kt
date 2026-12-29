package io.github.cfedgescanner.net

import io.github.cfedgescanner.core.IpFilter
import io.github.cfedgescanner.core.IppureInfo
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.core.ProxyCheckInfo
import io.github.cfedgescanner.core.ProxyCheckScoredResult
import io.github.cfedgescanner.model.ProbeMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class TlsProbeOutcome(
    val ok: Boolean,
    val tlsMs: Int = 0,
    val colo: String = "",
    val reason: String = ""
)

/**
 * Lightweight zero-speed-test TCP/TLS/WebSocket/IPPure probing engine.
 * All sockets register coroutine cancellation hooks and are strictly closed in finally blocks.
 * TLS probes enforce system CA trust and HostnameVerifier validation.
 * 轻量零测速网络探测引擎：取消感知 Socket、系统 CA + HostnameVerifier 真实证书校验与实时防假出口检测。
 */
class EdgeProbeEngine {

    private val secureRandom = SecureRandom()
    private val defaultSslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
    private val defaultHostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
    private val proxyCheckCache = ConcurrentHashMap<String, ProxyCheckInfo>()
    private val proxyCheckPrefixCache = ConcurrentHashMap<String, ProxyCheckInfo>()

    @Volatile
    private var proxyCheckCooldownUntilMs: Long = 0L

    @Volatile
    private var lastProxyCheckKeyHash: Int = 0

    /**
     * Resolves local device public IPv4 to detect and block self-exit false positives.
     */
    suspend fun fetchSelfPublicIp(): String? = withContext(Dispatchers.IO) {
        // Primary: my.ippure.com/v1/info (fast and reachable on mainland networks)
        val ippureRaw = httpGetSimple("https://my.ippure.com/v1/info").orEmpty()
        if (ippureRaw.isNotBlank()) {
            val info = ProbeParser.parseIppureInfo(ippureRaw, null)
            val ip = info?.exitIp?.trim().orEmpty()
            val ipLong = IpFilter.parseIpv4ToLong(ip)
            if (ipLong != null && !IpFilter.isNonPublic(ipLong)) {
                return@withContext ip
            }
        }

        // Secondary: speed.cloudflare.com/cdn-cgi/trace
        val cfTrace = httpGetSimple("https://speed.cloudflare.com/cdn-cgi/trace").orEmpty()
        for (line in cfTrace.lineSequence()) {
            if (line.startsWith("ip=")) {
                val candidate = line.substring(3).trim()
                val ipLong = IpFilter.parseIpv4ToLong(candidate)
                if (ipLong != null && !IpFilter.isNonPublic(ipLong)) {
                    return@withContext candidate
                }
            }
        }

        // Fallback: api.ipify.org
        val primary = httpGetSimple("https://api.ipify.org")?.trim()
        if (primary != null && IpFilter.isValidIpv4(primary)) {
            val ipLong = IpFilter.parseIpv4ToLong(primary)
            if (ipLong != null && !IpFilter.isNonPublic(ipLong)) {
                return@withContext primary
            }
        }

        // Fallback: 1.1.1.1/cdn-cgi/trace
        val trace = httpGetSimple("https://1.1.1.1/cdn-cgi/trace").orEmpty()
        for (line in trace.lineSequence()) {
            if (line.startsWith("ip=")) {
                val candidate = line.substring(3).trim()
                val ipLong = IpFilter.parseIpv4ToLong(candidate)
                if (ipLong != null && !IpFilter.isNonPublic(ipLong)) {
                    return@withContext candidate
                }
            }
        }
        null
    }

    /**
     * Fast TCP connectivity probe (1200ms default timeout).
     * Returns TCP handshake latency in ms, or null if unreachable.
     */
    suspend fun probeTcp(
        ip: String,
        port: Int,
        timeoutMs: Int = TCP_TIMEOUT_MS
    ): Int? = withContext(Dispatchers.IO) {
        currentCoroutineContext().ensureActive()
        withTimeoutOrNull(timeoutMs.toLong() + 400L) {
            val socket = Socket()
            val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
                runCatching { socket.close() }
            }
            val startNanos = System.nanoTime()
            try {
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                ((System.nanoTime() - startNanos) / 1_000_000L).toInt().coerceAtLeast(1)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                null
            } finally {
                cancelHandle?.dispose()
                runCatching { socket.close() }
            }
        }
    }

    /**
     * Lightweight TLS + HTTP probe without any speed-test payload download.
     * Supports GENERIC_TRACE and CUSTOM_HTTP verification modes.
     */
    suspend fun probeTlsHttp(
        ip: String,
        port: Int,
        mode: ProbeMode,
        sniHost: String,
        probePath: String,
        expectStatus: Int,
        expectHeader: String
    ): TlsProbeOutcome = withContext(Dispatchers.IO) {
        currentCoroutineContext().ensureActive()
        val cleanHost = sniHost.trim()
        if (!ProbeParser.isSafeSniHost(cleanHost)) {
            return@withContext TlsProbeOutcome(false, reason = "invalid sniHost")
        }
        val path = when (mode) {
            ProbeMode.GENERIC_TRACE -> "/cdn-cgi/trace"
            ProbeMode.CUSTOM_HTTP -> probePath.trim().let {
                if (it.isEmpty()) "/" else if (it.startsWith("/")) it else "/$it"
            }
        }
        if (!ProbeParser.isSafeProbePath(path)) {
            return@withContext TlsProbeOutcome(false, reason = "invalid probePath")
        }

        withTimeoutOrNull(TLS_HARD_DEADLINE_MS) {
            val rawSocket = Socket()
            val sslSocketRef = AtomicReference<SSLSocket?>(null)
            val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
                runCatching { sslSocketRef.get()?.close() }
                runCatching { rawSocket.close() }
            }
            try {
                rawSocket.tcpNoDelay = true
                rawSocket.soTimeout = TLS_READ_TIMEOUT_MS
                rawSocket.connect(InetSocketAddress(ip, port), TLS_CONNECT_TIMEOUT_MS)

                val wrapped = defaultSslFactory.createSocket(rawSocket, cleanHost, port, true) as SSLSocket
                sslSocketRef.set(wrapped)
                wrapped.soTimeout = TLS_READ_TIMEOUT_MS
                val params = wrapped.sslParameters
                params.serverNames = listOf(SNIHostName(cleanHost))
                params.endpointIdentificationAlgorithm = "HTTPS"
                wrapped.sslParameters = params

                val handshakeStart = System.nanoTime()
                wrapped.startHandshake()
                val tlsMs = ((System.nanoTime() - handshakeStart) / 1_000_000L).toInt().coerceAtLeast(1)

                if (!defaultHostnameVerifier.verify(cleanHost, wrapped.session)) {
                    return@withTimeoutOrNull TlsProbeOutcome(false, tlsMs, reason = "hostname verify failed")
                }

                val req = buildString {
                    append("GET ").append(path).append(" HTTP/1.1\r\n")
                    append("Host: ").append(cleanHost).append("\r\n")
                    append("User-Agent: Mozilla/5.0\r\n")
                    append("Accept: */*\r\n")
                    append("Connection: close\r\n\r\n")
                }
                val out = wrapped.outputStream
                out.write(req.toByteArray(Charsets.US_ASCII))
                out.flush()

                val stopAfterHeaders = (mode == ProbeMode.CUSTOM_HTTP && expectStatus in 300..399)
                val rawResponse = readLimitedHttp(
                    input = wrapped.inputStream,
                    maxBytes = MAX_PROBE_READ_BYTES,
                    stopAfterHeaders = stopAfterHeaders
                )
                val parsed = ProbeParser.parseHttpResponse(rawResponse)
                    ?: return@withTimeoutOrNull TlsProbeOutcome(false, tlsMs, reason = "invalid http response")

                val validation = when (mode) {
                    ProbeMode.GENERIC_TRACE -> ProbeParser.validateGenericTrace(parsed, cleanHost)
                    ProbeMode.CUSTOM_HTTP -> ProbeParser.validateCustomHttp(parsed, expectStatus, expectHeader)
                }
                TlsProbeOutcome(
                    ok = validation.passed,
                    tlsMs = tlsMs,
                    colo = validation.colo,
                    reason = validation.reason
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                TlsProbeOutcome(false, reason = t.message ?: t.javaClass.simpleName)
            } finally {
                cancelHandle?.dispose()
                runCatching { sslSocketRef.getAndSet(null)?.close() }
                runCatching { rawSocket.close() }
            }
        } ?: TlsProbeOutcome(false, reason = "tls deadline exceeded")
    }

    /**
     * Optional RFC 6455 WebSocket upgrade handshake verification using system CA validation.
     */
    suspend fun probeWebSocket(
        ip: String,
        port: Int,
        sniHost: String,
        wsPath: String = "/"
    ): Boolean = withContext(Dispatchers.IO) {
        currentCoroutineContext().ensureActive()
        val cleanHost = sniHost.trim()
        if (!ProbeParser.isSafeSniHost(cleanHost)) return@withContext false
        val path = wsPath.trim().let { if (it.isEmpty()) "/" else if (it.startsWith("/")) it else "/$it" }
        if (!ProbeParser.isSafeProbePath(path)) return@withContext false

        withTimeoutOrNull(WS_HARD_DEADLINE_MS) {
            val rawSocket = Socket()
            val sslSocketRef = AtomicReference<SSLSocket?>(null)
            val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
                runCatching { sslSocketRef.get()?.close() }
                runCatching { rawSocket.close() }
            }
            try {
                rawSocket.tcpNoDelay = true
                rawSocket.soTimeout = WS_READ_TIMEOUT_MS
                rawSocket.connect(InetSocketAddress(ip, port), WS_CONNECT_TIMEOUT_MS)

                val wrapped = defaultSslFactory.createSocket(rawSocket, cleanHost, port, true) as SSLSocket
                sslSocketRef.set(wrapped)
                wrapped.soTimeout = WS_READ_TIMEOUT_MS
                val params = wrapped.sslParameters
                params.serverNames = listOf(SNIHostName(cleanHost))
                params.endpointIdentificationAlgorithm = "HTTPS"
                wrapped.sslParameters = params

                wrapped.startHandshake()
                if (!defaultHostnameVerifier.verify(cleanHost, wrapped.session)) {
                    return@withTimeoutOrNull false
                }

                val keyBytes = ByteArray(16)
                secureRandom.nextBytes(keyBytes)
                val wsKey = Base64.getEncoder().encodeToString(keyBytes)

                val req = buildString {
                    append("GET ").append(path).append(" HTTP/1.1\r\n")
                    append("Host: ").append(cleanHost).append("\r\n")
                    append("Upgrade: websocket\r\n")
                    append("Connection: Upgrade\r\n")
                    append("Sec-WebSocket-Key: ").append(wsKey).append("\r\n")
                    append("Sec-WebSocket-Version: 13\r\n")
                    append("User-Agent: Mozilla/5.0\r\n\r\n")
                }
                val out = wrapped.outputStream
                out.write(req.toByteArray(Charsets.US_ASCII))
                out.flush()

                val headText = readLimitedHttp(
                    input = wrapped.inputStream,
                    maxBytes = 4096,
                    stopAfterHeaders = true
                )
                val parsed = ProbeParser.parseHttpResponse(headText) ?: return@withTimeoutOrNull false
                ProbeParser.validateWebSocketHandshake(parsed, wsKey)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                false
            } finally {
                cancelHandle?.dispose()
                runCatching { sslSocketRef.getAndSet(null)?.close() }
                runCatching { rawSocket.close() }
            }
        } ?: false
    }

    /**
     * Real-time residential & exit IP inspection via target ip:port -> my.ippure.com/v1/info.
     * Uses tuned timeouts and 1 bounded retry to minimize transient fraudScore=-1 (R--) outcomes.
     * Strictly enforces default system CA trust and HostnameVerifier for "my.ippure.com".
     */
    suspend fun probeIppure(
        ip: String,
        port: Int,
        selfPublicIp: String?
    ): IppureInfo? = withContext(Dispatchers.IO) {
        withTimeoutOrNull(IPPURE_TOTAL_DEADLINE_MS) {
            retryOnceOnNull(delayMs = IPPURE_RETRY_DELAY_MS) {
                currentCoroutineContext().ensureActive()
                probeIppureOnce(ip, port, selfPublicIp)
            }
        }
    }

    private suspend fun probeIppureOnce(
        ip: String,
        port: Int,
        selfPublicIp: String?
    ): IppureInfo? = withTimeoutOrNull(IPPURE_ONCE_DEADLINE_MS) {
        currentCoroutineContext().ensureActive()
        val rawSocket = Socket()
        val sslSocketRef = AtomicReference<SSLSocket?>(null)
        val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
            runCatching { sslSocketRef.get()?.close() }
            runCatching { rawSocket.close() }
        }
        try {
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = IPPURE_READ_TIMEOUT_MS
            rawSocket.connect(InetSocketAddress(ip, port), IPPURE_CONNECT_TIMEOUT_MS)

            val wrapped = defaultSslFactory.createSocket(rawSocket, IPPURE_HOST, port, true) as SSLSocket
            sslSocketRef.set(wrapped)
            wrapped.soTimeout = IPPURE_READ_TIMEOUT_MS
            val params = wrapped.sslParameters
            params.serverNames = listOf(SNIHostName(IPPURE_HOST))
            params.endpointIdentificationAlgorithm = "HTTPS"
            wrapped.sslParameters = params

            wrapped.startHandshake()
            if (!defaultHostnameVerifier.verify(IPPURE_HOST, wrapped.session)) {
                return@withTimeoutOrNull null
            }

            val req = buildString {
                append("GET /v1/info HTTP/1.1\r\n")
                append("Host: ").append(IPPURE_HOST).append("\r\n")
                append("User-Agent: Mozilla/5.0\r\n")
                append("Accept: application/json\r\n")
                append("Connection: close\r\n\r\n")
            }
            val out = wrapped.outputStream
            out.write(req.toByteArray(Charsets.US_ASCII))
            out.flush()

            val rawResponse = readLimitedHttp(
                input = wrapped.inputStream,
                maxBytes = MAX_IPPURE_READ_BYTES,
                stopAfterHeaders = false
            )
            val parsed = ProbeParser.parseHttpResponse(rawResponse) ?: return@withTimeoutOrNull null
            if (parsed.statusCode != 200) return@withTimeoutOrNull null
            ProbeParser.parseIppureInfo(parsed.body, selfPublicIp)
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            null
        } finally {
            cancelHandle?.dispose()
            runCatching { sslSocketRef.getAndSet(null)?.close() }
            runCatching { rawSocket.close() }
        }
    }

    /**
     * Checks Cloudflare Turnstile API through candidate ip:port to catch CF-mitigated dirty exits.
     * Mirrors server-side Turnstile shield probe (true = blocked by CF 403/cf-mitigated/challenge).
     */
    suspend fun probeCfShieldBlocked(ip: String, port: Int): Boolean = withContext(Dispatchers.IO) {
        currentCoroutineContext().ensureActive()
        withTimeoutOrNull(CF_SHIELD_DEADLINE_MS) {
            val rawSocket = Socket()
            val sslSocketRef = AtomicReference<SSLSocket?>(null)
            val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
                runCatching { sslSocketRef.get()?.close() }
                runCatching { rawSocket.close() }
            }
            try {
                rawSocket.tcpNoDelay = true
                rawSocket.soTimeout = CF_SHIELD_READ_TIMEOUT_MS
                rawSocket.connect(InetSocketAddress(ip, port), CF_SHIELD_CONNECT_TIMEOUT_MS)

                val wrapped = defaultSslFactory.createSocket(rawSocket, CF_SHIELD_HOST, port, true) as SSLSocket
                sslSocketRef.set(wrapped)
                wrapped.soTimeout = CF_SHIELD_READ_TIMEOUT_MS
                val params = wrapped.sslParameters
                params.serverNames = listOf(SNIHostName(CF_SHIELD_HOST))
                params.endpointIdentificationAlgorithm = "HTTPS"
                wrapped.sslParameters = params

                wrapped.startHandshake()
                if (!defaultHostnameVerifier.verify(CF_SHIELD_HOST, wrapped.session)) {
                    return@withTimeoutOrNull false
                }
                val req = buildString {
                    append("GET /turnstile/v0/api.js HTTP/1.1\r\n")
                    append("Host: ").append(CF_SHIELD_HOST).append("\r\n")
                    append("User-Agent: Mozilla/5.0\r\n")
                    append("Accept: text/javascript,*/*;q=0.8\r\n")
                    append("Connection: close\r\n\r\n")
                }
                wrapped.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                wrapped.outputStream.flush()
                val raw = readLimitedHttp(
                    input = wrapped.inputStream,
                    maxBytes = 4096,
                    stopAfterHeaders = true
                )
                val parsed = ProbeParser.parseHttpResponse(raw) ?: return@withTimeoutOrNull false
                val mitigated = parsed.firstHeader("cf-mitigated") != null
                mitigated || parsed.statusCode == 403 || parsed.statusCode == 530
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                false
            } finally {
                cancelHandle?.dispose()
                runCatching { sslSocketRef.getAndSet(null)?.close() }
                runCatching { rawSocket.close() }
            }
        } ?: false
    }

    /**
     * Secondary HTTPS purity lookup via proxycheck.io/v2 for IPv6 exits (where IPPure omits fraudScore)
     * or hits whose IPPure probe timed out. Reuses /64 and mother-host (ingress /24 + exit /48)
     * prefix cache to save ~80% quota, supports optional API key (1,000/day free), and enforces
     * a 30-min rate-limit cooldown.
     */
    suspend fun enrichWithProxyCheck(
        ingressIp: String,
        exitIp: String,
        existingIsResidential: Boolean,
        existingCountry: String,
        existingAsn: Int,
        existingOrg: String,
        proxyCheckApiKey: String = ""
    ): ProxyCheckScoredResult? = withContext(Dispatchers.IO) {
        currentCoroutineContext().ensureActive()
        val cleanKey = proxyCheckApiKey.trim()
        val keyHash = cleanKey.hashCode()
        if (keyHash != lastProxyCheckKeyHash) {
            lastProxyCheckKeyHash = keyHash
            proxyCheckCooldownUntilMs = 0L
        }

        val now = System.currentTimeMillis()
        val cleanExit = exitIp.trim()
        val cleanIngress = ingressIp.trim()
        val exitV6P64 = if (cleanExit.isNotEmpty()) ProbeParser.ipv6PrefixKey(cleanExit, 4) else null
        val exitV6P48 = if (cleanExit.isNotEmpty()) ProbeParser.ipv6PrefixKey(cleanExit, 3) else null
        val ingress24 = if (cleanIngress.isNotEmpty()) ProbeParser.ipv4Slash24Key(cleanIngress) else null
        val motherHostKey = if (ingress24 != null && exitV6P48 != null) "mhost:$ingress24:$exitV6P48" else null

        fun lookupExitCached(): ProxyCheckInfo? {
            if (cleanExit.isEmpty()) return null
            proxyCheckCache[cleanExit]?.let { return it }
            exitV6P64?.let { k -> proxyCheckPrefixCache[k]?.let { return it } }
            motherHostKey?.let { k -> proxyCheckPrefixCache[k]?.let { return it } }
            return null
        }

        val cachedExitBefore = lookupExitCached()
        val cachedIngressBefore = if (cleanIngress.isNotEmpty()) proxyCheckCache[cleanIngress] else null

        val missing = ArrayList<String>(2)
        if (cleanExit.isNotEmpty() && cachedExitBefore == null) {
            missing.add(cleanExit)
        }
        if (cleanIngress.isNotEmpty() && !cleanIngress.equals(cleanExit, ignoreCase = true) && cachedIngressBefore == null) {
            missing.add(cleanIngress)
        }

        if (missing.isNotEmpty() && now >= proxyCheckCooldownUntilMs) {
            withTimeoutOrNull(PROXYCHECK_DEADLINE_MS) {
                val fetched = fetchProxyCheckBatch(missing, cleanKey)
                if (fetched == null) {
                    proxyCheckCooldownUntilMs = System.currentTimeMillis() + PROXYCHECK_COOLDOWN_MS
                } else {
                    for ((ip, info) in fetched) {
                        proxyCheckCache[ip] = info
                        if (ip.equals(cleanExit, ignoreCase = true)) {
                            exitV6P64?.let { proxyCheckPrefixCache.putIfAbsent(it, info) }
                            motherHostKey?.let { proxyCheckPrefixCache.putIfAbsent(it, info) }
                        } else {
                            ProbeParser.ipv6PrefixKey(ip, 4)?.let { proxyCheckPrefixCache.putIfAbsent(it, info) }
                        }
                    }
                }
            }
        }

        val exitInfo = lookupExitCached()
        val ingressInfo = if (cleanIngress.isNotEmpty()) proxyCheckCache[cleanIngress] else null
        ProbeParser.computeProxyCheckScoring(
            exitIp = cleanExit,
            ingressIp = cleanIngress,
            exitInfo = exitInfo,
            ingressInfo = ingressInfo,
            existingIsResidential = existingIsResidential,
            existingCountry = existingCountry,
            existingAsn = existingAsn,
            existingOrg = existingOrg
        )
    }

    private suspend fun fetchProxyCheckBatch(ips: List<String>, apiKey: String = ""): Map<String, ProxyCheckInfo>? {
        val connRef = AtomicReference<HttpURLConnection?>(null)
        val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
            runCatching { connRef.get()?.disconnect() }
        }
        return try {
            val formBody = "ips=" + URLEncoder.encode(ips.joinToString(","), "UTF-8")
            val targetUrl = if (apiKey.isNotEmpty() && ProbeParser.isSafeBearerToken(apiKey)) {
                "$PROXYCHECK_URL&key=" + URLEncoder.encode(apiKey, "UTF-8")
            } else {
                PROXYCHECK_URL
            }
            val conn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                instanceFollowRedirects = false
                connectTimeout = PROXYCHECK_CONNECT_TIMEOUT_MS
                readTimeout = PROXYCHECK_READ_TIMEOUT_MS
                setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "CFEdgeScanner/1.3")
            }
            connRef.set(conn)
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { writer ->
                writer.write(formBody)
                writer.flush()
            }
            val code = conn.responseCode
            if (code == 429 || code == 403) {
                runCatching { conn.errorStream?.close() }
                return null
            }
            if (code !in 200..299) {
                runCatching { conn.errorStream?.close() }
                return emptyMap()
            }
            val body = conn.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                var total = 0
                while (total < MAX_IPPURE_READ_BYTES) {
                    val n = input.read(buf, 0, minOf(buf.size, MAX_IPPURE_READ_BYTES - total))
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    total += n
                }
                out.toString(Charsets.UTF_8.name())
            }
            ProbeParser.parseProxyCheckMap(body)
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            emptyMap()
        } finally {
            cancelHandle?.dispose()
            runCatching { connRef.getAndSet(null)?.disconnect() }
        }
    }

    private suspend fun httpGetSimple(urlStr: String): String? {
        val connRef = AtomicReference<HttpURLConnection?>(null)
        val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
            runCatching { connRef.get()?.disconnect() }
        }
        return try {
            val c = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 4000
                readTimeout = 4000
                setRequestProperty("User-Agent", "CFEdgeScanner/1.0")
            }
            connRef.set(c)
            if (c.responseCode !in 200..299) {
                runCatching { c.errorStream?.close() }
                return null
            }
            c.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                var total = 0
                while (total < MAX_SIMPLE_GET_BYTES) {
                    val n = input.read(buf, 0, minOf(buf.size, MAX_SIMPLE_GET_BYTES - total))
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    total += n
                }
                out.toString(Charsets.UTF_8.name())
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            null
        } finally {
            cancelHandle?.dispose()
            runCatching { connRef.getAndSet(null)?.disconnect() }
        }
    }

    private fun readLimitedHttp(
        input: InputStream,
        maxBytes: Int,
        stopAfterHeaders: Boolean
    ): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        var total = 0
        while (total < maxBytes) {
            val n = try {
                input.read(buf, 0, minOf(buf.size, maxBytes - total))
            } catch (_: java.net.SocketTimeoutException) {
                break
            }
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
            if (stopAfterHeaders && containsHeaderTerminator(out)) {
                break
            }
        }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun containsHeaderTerminator(baos: ByteArrayOutputStream): Boolean {
        val bytes = baos.toByteArray()
        for (i in 0..bytes.size - 4) {
            if (bytes[i] == '\r'.code.toByte() &&
                bytes[i + 1] == '\n'.code.toByte() &&
                bytes[i + 2] == '\r'.code.toByte() &&
                bytes[i + 3] == '\n'.code.toByte()
            ) {
                return true
            }
        }
        return false
    }

    companion object {
        const val TCP_TIMEOUT_MS = 1200
        const val TLS_CONNECT_TIMEOUT_MS = 1500
        const val TLS_READ_TIMEOUT_MS = 2200
        const val TLS_HARD_DEADLINE_MS = 4200L
        const val WS_CONNECT_TIMEOUT_MS = 1800
        const val WS_READ_TIMEOUT_MS = 2200
        const val WS_HARD_DEADLINE_MS = 3800L
        const val IPPURE_CONNECT_TIMEOUT_MS = 2500
        const val IPPURE_READ_TIMEOUT_MS = 4500
        const val IPPURE_ONCE_DEADLINE_MS = 5500L
        const val IPPURE_TOTAL_DEADLINE_MS = 11500L
        const val IPPURE_RETRY_DELAY_MS = 150L
        const val CF_SHIELD_CONNECT_TIMEOUT_MS = 2000
        const val CF_SHIELD_READ_TIMEOUT_MS = 2500
        const val CF_SHIELD_DEADLINE_MS = 4000L
        const val PROXYCHECK_CONNECT_TIMEOUT_MS = 3500
        const val PROXYCHECK_READ_TIMEOUT_MS = 4000
        const val PROXYCHECK_DEADLINE_MS = 5500L
        const val PROXYCHECK_COOLDOWN_MS = 30L * 60L * 1000L
        const val MAX_PROBE_READ_BYTES = 8192
        const val MAX_IPPURE_READ_BYTES = 16384
        const val MAX_SIMPLE_GET_BYTES = 2 * 1024 * 1024
        const val IPPURE_HOST = "my.ippure.com"
        const val CF_SHIELD_HOST = "challenges.cloudflare.com"
        const val PROXYCHECK_URL = "https://proxycheck.io/v2/?vpn=1&asn=1&risk=1"

        /**
         * Bounded single retry helper (max 2 attempts total) with coroutine cancellation safety.
         */
        suspend fun <T> retryOnceOnNull(
            delayMs: Long = IPPURE_RETRY_DELAY_MS,
            block: suspend (attempt: Int) -> T?
        ): T? {
            val first = block(0)
            if (first != null) return first
            if (delayMs > 0L) delay(delayMs)
            currentCoroutineContext().ensureActive()
            return block(1)
        }
    }
}
