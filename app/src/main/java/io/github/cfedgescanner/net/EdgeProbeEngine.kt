package io.github.cfedgescanner.net

import io.github.cfedgescanner.core.IpFilter
import io.github.cfedgescanner.core.IppureInfo
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.model.ProbeMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.util.Base64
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
        val socket = Socket()
        val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
            runCatching { socket.close() }
        }
        val startNanos = System.nanoTime()
        try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(ip, port), timeoutMs)
            val elapsedMs = ((System.nanoTime() - startNanos) / 1_000_000L).toInt().coerceAtLeast(1)
            elapsedMs
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            null
        } finally {
            cancelHandle?.dispose()
            runCatching { socket.close() }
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

            val handshakeStart = System.nanoTime()
            wrapped.startHandshake()
            val tlsMs = ((System.nanoTime() - handshakeStart) / 1_000_000L).toInt().coerceAtLeast(1)

            if (!defaultHostnameVerifier.verify(cleanHost, wrapped.session)) {
                return@withContext TlsProbeOutcome(false, tlsMs, reason = "hostname verify failed")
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
                ?: return@withContext TlsProbeOutcome(false, tlsMs, reason = "invalid http response")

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
                return@withContext false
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

            // Stop immediately once response headers end (\r\n\r\n) so an upgraded socket doesn't stall
            val headText = readLimitedHttp(
                input = wrapped.inputStream,
                maxBytes = 4096,
                stopAfterHeaders = true
            )
            val parsed = ProbeParser.parseHttpResponse(headText) ?: return@withContext false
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
        retryOnceOnNull(delayMs = IPPURE_RETRY_DELAY_MS) {
            currentCoroutineContext().ensureActive()
            probeIppureOnce(ip, port, selfPublicIp)
        }
    }

    private suspend fun probeIppureOnce(
        ip: String,
        port: Int,
        selfPublicIp: String?
    ): IppureInfo? {
        currentCoroutineContext().ensureActive()
        val rawSocket = Socket()
        val sslSocketRef = AtomicReference<SSLSocket?>(null)
        val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
            runCatching { sslSocketRef.get()?.close() }
            runCatching { rawSocket.close() }
        }
        return try {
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
                return null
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
            val parsed = ProbeParser.parseHttpResponse(rawResponse) ?: return null
            if (parsed.statusCode != 200) return null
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
        const val WS_CONNECT_TIMEOUT_MS = 1800
        const val WS_READ_TIMEOUT_MS = 2200
        const val IPPURE_CONNECT_TIMEOUT_MS = 2500
        const val IPPURE_READ_TIMEOUT_MS = 4500
        const val IPPURE_RETRY_DELAY_MS = 150L
        const val MAX_PROBE_READ_BYTES = 8192
        const val MAX_IPPURE_READ_BYTES = 16384
        const val MAX_SIMPLE_GET_BYTES = 2 * 1024 * 1024
        const val IPPURE_HOST = "my.ippure.com"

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
