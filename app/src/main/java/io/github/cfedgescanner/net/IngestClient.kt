package io.github.cfedgescanner.net

import io.github.cfedgescanner.core.MiniJson
import io.github.cfedgescanner.core.MiniJson.booleanOrNull
import io.github.cfedgescanner.core.MiniJson.intOrNull
import io.github.cfedgescanner.core.MiniJson.longOrNull
import io.github.cfedgescanner.core.MiniJson.objectOrNull
import io.github.cfedgescanner.core.MiniJson.stringOrNull
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.core.UploadFilterResult
import io.github.cfedgescanner.model.HitResult
import io.github.cfedgescanner.model.QueueStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.concurrent.atomic.AtomicReference

data class UploadReport(
    val ok: Boolean,
    val submittedCount: Int,
    val uploadedEndpoints: List<String>,
    val batchesSent: Int,
    val message: String,
    val filterStats: UploadFilterResult? = null
)

data class IngestBatchOutcome(
    val effectiveOk: Boolean,
    val accepted: Int = 0,
    val added: Int = 0,
    val duplicate: Int = 0,
    val rejected: Int = 0,
    val queueCount: Int = -1,
    val errorDetail: String = ""
)

/**
 * Worker ingest & queue status HTTP client.
 * Enforces strict HTTPS URI validation, no HTTP redirects, CRLF-safe Bearer auth,
 * 500-item batching with {"entries": [...]} contract, response JSON validation,
 * port-80 & self-exit exclusion, and automatic #cc=XX tagging.
 * Worker 上报与状态查询客户端：严格 HTTPS URI、禁重定向、对齐 {"entries":[...]} 与 queue_count 契约。
 */
class IngestClient {

    suspend fun fetchStatus(workerUrl: String, bearerToken: String): QueueStatus =
        withContext(Dispatchers.IO) {
            val baseUrl = workerUrl.trim().trimEnd('/')
            val token = bearerToken.trim()
            if (!ProbeParser.isSafeWorkerUrl(baseUrl) || !ProbeParser.isSafeBearerToken(token)) {
                return@withContext QueueStatus(
                    configured = false,
                    reachable = false,
                    checkedAt = System.currentTimeMillis()
                )
            }

            val connRef = AtomicReference<HttpURLConnection?>(null)
            val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
                runCatching { connRef.get()?.disconnect() }
            }
            try {
                // Try /pool-context first for Personal-compatible Workers (read-only live pool sync),
                // falling back cleanly to /status on generic workers returning 404.
                val first = executeGetJson(connRef, "$baseUrl/pool-context", token)
                val (code, body) = if (first.first == 404) {
                    executeGetJson(connRef, "$baseUrl/status", token)
                } else {
                    first
                }
                if (code !in 200..299) {
                    return@withContext QueueStatus(
                        configured = true,
                        reachable = false,
                        lastError = "HTTP $code",
                        checkedAt = System.currentTimeMillis()
                    )
                }
                parseStatusJson(body)
            } catch (t: Throwable) {
                QueueStatus(
                    configured = true,
                    reachable = false,
                    lastError = t.message ?: t.javaClass.simpleName,
                    checkedAt = System.currentTimeMillis()
                )
            } finally {
                cancelHandle?.dispose()
                runCatching { connRef.getAndSet(null)?.disconnect() }
            }
        }

    private fun executeGetJson(
        connRef: AtomicReference<HttpURLConnection?>,
        urlStr: String,
        token: String
    ): Pair<Int, String> {
        val connection = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            instanceFollowRedirects = false
            connectTimeout = TIMEOUT_MS
            readTimeout = TIMEOUT_MS
            setRequestProperty("Authorization", "Bearer $token")
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "CFEdgeScanner/1.3")
        }
        connRef.set(connection)
        val code = connection.responseCode
        val body = readBodySafe(connection, code in 200..299)
        runCatching { connection.disconnect() }
        connRef.set(null)
        return code to body
    }

    suspend fun uploadHits(
        workerUrl: String,
        bearerToken: String,
        hits: List<HitResult>,
        onlyClean: Boolean,
        onlyResidential: Boolean,
        regionId: String,
        maxTlsMs: Int = ProbeParser.DEFAULT_MAX_TLS_MS,
        inPoolIps: Set<String> = emptySet(),
        maxCleanRisk: Int = ProbeParser.DEFAULT_MAX_UPLOAD_RISK
    ): UploadReport = withContext(Dispatchers.IO) {
        val baseUrl = workerUrl.trim().trimEnd('/')
        val token = bearerToken.trim()
        if (!ProbeParser.isSafeWorkerUrl(baseUrl) || !ProbeParser.isSafeBearerToken(token)) {
            return@withContext UploadReport(
                ok = false,
                submittedCount = 0,
                uploadedEndpoints = emptyList(),
                batchesSent = 0,
                message = "Invalid or unconfigured Worker HTTPS URL / Token"
            )
        }

        val filterResult = ProbeParser.filterHitsWithStats(
            hits = hits,
            onlyClean = onlyClean,
            onlyResidential = onlyResidential,
            maxTlsMs = maxTlsMs,
            inPoolIps = inPoolIps,
            maxCleanRisk = maxCleanRisk
        )
        val eligible = filterResult.eligible
        if (eligible.isEmpty()) {
            return@withContext UploadReport(
                ok = true,
                submittedCount = 0,
                uploadedEndpoints = emptyList(),
                batchesSent = 0,
                message = "No eligible hits after filtering",
                filterStats = filterResult
            )
        }

        val uploaded = ArrayList<String>(eligible.size)
        var batches = 0
        var totalAccepted = 0
        var totalAdded = 0
        var totalDuplicate = 0
        var totalRejected = 0

        val chunks = eligible.chunked(MAX_BATCH_SIZE)
        for (chunk in chunks) {
            val formattedLines = chunk.map { ProbeParser.formatExtraTxtLine(it) }
            val outcome = postIngestBatch(
                ingestUrl = "$baseUrl/ingest",
                token = token,
                lines = formattedLines
            )
            totalAccepted += outcome.accepted
            totalAdded += outcome.added
            totalDuplicate += outcome.duplicate
            totalRejected += outcome.rejected

            if (!outcome.effectiveOk) {
                val summary = if (outcome.errorDetail.isNotBlank()) {
                    outcome.errorDetail
                } else {
                    formatBatchSummary(totalAccepted, totalAdded, totalDuplicate, totalRejected)
                }
                return@withContext UploadReport(
                    ok = false,
                    submittedCount = uploaded.size,
                    uploadedEndpoints = uploaded,
                    batchesSent = batches,
                    message = summary,
                    filterStats = filterResult
                )
            }
            batches++
            uploaded.addAll(chunk.map { it.endpoint })
        }

        UploadReport(
            ok = true,
            submittedCount = uploaded.size,
            uploadedEndpoints = uploaded,
            batchesSent = batches,
            message = formatBatchSummary(totalAccepted, totalAdded, totalDuplicate, totalRejected),
            filterStats = filterResult
        )
    }

    private suspend fun postIngestBatch(
        ingestUrl: String,
        token: String,
        lines: List<String>
    ): IngestBatchOutcome {
        val payload = encodeIngestPayload(lines)
        return executePost(ingestUrl, token, payload)
    }

    private suspend fun executePost(
        urlStr: String,
        token: String,
        bodyText: String
    ): IngestBatchOutcome {
        val connRef = AtomicReference<HttpURLConnection?>(null)
        val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion {
            runCatching { connRef.get()?.disconnect() }
        }
        return try {
            val connection = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                instanceFollowRedirects = false
                connectTimeout = TIMEOUT_MS
                readTimeout = TIMEOUT_MS
                setRequestProperty("Authorization", "Bearer $token")
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "CFEdgeScanner/1.3")
            }
            connRef.set(connection)
            OutputStreamWriter(connection.outputStream, Charsets.UTF_8).use { writer ->
                writer.write(bodyText)
                writer.flush()
            }
            val code = connection.responseCode
            val resp = readBodySafe(connection, code in 200..299)
            parseIngestBatchResponse(code, resp)
        } catch (t: Throwable) {
            IngestBatchOutcome(
                effectiveOk = false,
                errorDetail = t.message ?: t.javaClass.simpleName
            )
        } finally {
            cancelHandle?.dispose()
            runCatching { connRef.getAndSet(null)?.disconnect() }
        }
    }

    private fun readBodySafe(conn: HttpURLConnection, isSuccess: Boolean): String {
        return try {
            val stream = if (isSuccess) conn.inputStream else conn.errorStream
            if (stream == null) return ""
            stream.use { input ->
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                var total = 0
                while (total < MAX_RESPONSE_BYTES) {
                    val n = input.read(buf, 0, minOf(buf.size, MAX_RESPONSE_BYTES - total))
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    total += n
                }
                out.toString(Charsets.UTF_8.name())
            }
        } catch (_: Throwable) {
            ""
        }
    }

    companion object {
        const val MAX_BATCH_SIZE = 500
        private const val TIMEOUT_MS = 10000
        private const val MAX_RESPONSE_BYTES = 512 * 1024

        private val TIME_FMT: DateTimeFormatter =
            DateTimeFormatter.ofPattern("MM-dd HH:mm").withZone(ZoneId.systemDefault())

        fun encodeIngestPayload(lines: List<String>): String =
            MiniJson.encode(mapOf("entries" to lines))

        fun formatBatchSummary(accepted: Int, added: Int, duplicate: Int, rejected: Int): String =
            "accepted=$accepted, added=$added, dup=$duplicate, rejected=$rejected"

        /**
         * Parses POST /ingest response JSON (ok, accepted, added, duplicate, rejected, queue_count).
         * Treats ok == false or (accepted == 0 && rejected > 0) as failed so hits are NOT marked uploaded.
         */
        fun parseIngestBatchResponse(httpCode: Int, responseBody: String): IngestBatchOutcome {
            if (httpCode !in 200..299) {
                return IngestBatchOutcome(
                    effectiveOk = false,
                    errorDetail = "HTTP $httpCode ${responseBody.take(120)}".trim()
                )
            }

            val obj = MiniJson.parseObject(responseBody)
                ?: return IngestBatchOutcome(
                    effectiveOk = false,
                    errorDetail = "Invalid JSON response from /ingest"
                )

            val okFlag = obj.booleanOrNull("ok") ?: false
            val accepted = obj.intOrNull("accepted") ?: 0
            val added = obj.intOrNull("added") ?: 0
            val duplicate = obj.intOrNull("duplicate", "duplicates") ?: 0
            val rejected = obj.intOrNull("rejected") ?: 0
            val queueCount = obj.intOrNull("queue_count", "queueCount") ?: -1

            val effectiveOk = okFlag && !(accepted == 0 && rejected > 0)
            val errDetail = if (!effectiveOk) {
                val errMsg = obj.stringOrNull("error", "message").orEmpty()
                val summary = formatBatchSummary(accepted, added, duplicate, rejected)
                if (errMsg.isNotBlank()) "$errMsg ($summary)" else summary
            } else {
                ""
            }

            return IngestBatchOutcome(
                effectiveOk = effectiveOk,
                accepted = accepted,
                added = added,
                duplicate = duplicate,
                rejected = rejected,
                queueCount = queueCount,
                errorDetail = errDetail
            )
        }

        fun parseStatusJson(body: String): QueueStatus {
            val obj = MiniJson.parseObject(body) ?: return QueueStatus(
                configured = true,
                reachable = true,
                checkedAt = System.currentTimeMillis()
            )
            val queueObj = obj.objectOrNull("queue", "data")
            val pending = obj.intOrNull(
                "queue_count", "queueCount",
                "pending", "pendingCount", "pending_count", "queued", "queueSize", "queue_size", "count"
            ) ?: queueObj?.intOrNull("queue_count", "queueCount", "pending", "count", "size") ?: 0

            val totalReceived = obj.intOrNull(
                "total_ingested", "totalIngested",
                "totalReceived", "total_received", "accepted"
            ) ?: queueObj?.intOrNull("total_ingested", "totalReceived", "total_received") ?: 0

            val rawLastConsumed = obj.stringOrNull(
                "last_consumed_at", "lastConsumedAt", "lastAckAt", "last_ack_at",
                "lastPullAt", "last_pull_at", "lastPulledAt", "last_pulled_at", "updatedAt"
            ) ?: queueObj?.stringOrNull("last_consumed_at", "lastConsumedAt")

            val lastConsumedFormatted = formatTimestampIfEpoch(
                rawLastConsumed,
                obj.longOrNull("last_consumed_at", "lastConsumedAt", "lastAckAt", "last_ack_at")
            )

            val poolCount = obj.intOrNull("pool_count", "poolCount") ?: 0
            val poolIps = (obj["pool_ips"] as? List<*>)
                ?.mapNotNull { (it as? String)?.trim()?.takeIf { s -> s.isNotEmpty() } }
                ?.toSet()
                .orEmpty()
            val poolCidrs = (obj["pool_cidrs"] as? List<*>)
                ?.mapNotNull { (it as? String)?.trim()?.takeIf { s -> s.contains('/') } }
                .orEmpty()
            val poolCidrsByRegion = HashMap<String, List<String>>()
            val byRegionObj = obj.objectOrNull("pool_cidrs_by_region", "poolCidrsByRegion")
            if (byRegionObj != null) {
                for ((regionKey, rawList) in byRegionObj) {
                    val normKey = regionKey.trim().uppercase()
                    if (normKey.isEmpty()) continue
                    val cidrs = (rawList as? List<*>)
                        ?.mapNotNull { (it as? String)?.trim()?.takeIf { s -> s.contains('/') } }
                        .orEmpty()
                    if (cidrs.isNotEmpty()) {
                        poolCidrsByRegion[normKey] = cidrs
                    }
                }
            }

            return QueueStatus(
                configured = true,
                reachable = true,
                pendingCount = pending.coerceAtLeast(0),
                totalReceived = totalReceived.coerceAtLeast(0),
                lastConsumedAt = lastConsumedFormatted,
                checkedAt = System.currentTimeMillis(),
                poolCount = poolCount.coerceAtLeast(0),
                poolIps = poolIps,
                poolCidrs = poolCidrs,
                poolCidrsByRegion = poolCidrsByRegion
            )
        }

        private fun formatTimestampIfEpoch(rawStr: String?, epochNum: Long?): String {
            if (epochNum != null && epochNum > 1_000_000_000L) {
                val millis = if (epochNum < 100_000_000_000L) epochNum * 1000L else epochNum
                return runCatching { TIME_FMT.format(Instant.ofEpochMilli(millis)) }.getOrDefault(epochNum.toString())
            }
            val clean = rawStr?.trim().orEmpty()
            if (clean.isEmpty() || clean == "0" || clean.equals("null", ignoreCase = true)) return ""
            val asLong = clean.toLongOrNull()
            if (asLong != null && asLong > 1_000_000_000L) {
                val millis = if (asLong < 100_000_000_000L) asLong * 1000L else asLong
                return runCatching { TIME_FMT.format(Instant.ofEpochMilli(millis)) }.getOrDefault(clean)
            }
            return runCatching { TIME_FMT.format(Instant.parse(clean)) }.getOrDefault(clean.take(19))
        }
    }
}
