package io.github.cfedgescanner.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import io.github.cfedgescanner.core.MiniJson
import io.github.cfedgescanner.core.MiniJson.intOrNull
import io.github.cfedgescanner.core.MiniJson.stringOrNull
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.model.CandidateEndpoint
import io.github.cfedgescanner.model.CheckpointState
import io.github.cfedgescanner.model.HitResult
import io.github.cfedgescanner.model.ScanProfile

/**
 * Lightweight native SQLiteOpenHelper storage (zero Room overhead) with synchronized
 * transactional batch writes.
 * 轻量级原生 SQLite 存储（零 Room 体积负担），内置线程安全锁与事务批量写入。
 */
class ScannerDatabase private constructor(context: Context) :
    SQLiteOpenHelper(context.applicationContext, DB_NAME, null, DB_VERSION) {

    private val dbLock = Any()

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS asn_prefix_cache (
                asn INTEGER PRIMARY KEY,
                prefixes TEXT NOT NULL,
                fetched_at INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS scanned_ips (
                ip TEXT PRIMARY KEY,
                scanned_at INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE INDEX IF NOT EXISTS idx_scanned_ips_time
            ON scanned_ips(scanned_at)
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS scan_checkpoint (
                id INTEGER PRIMARY KEY,
                region_id TEXT NOT NULL,
                profile TEXT NOT NULL,
                remaining_json TEXT NOT NULL,
                stats_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS scan_results (
                endpoint TEXT PRIMARY KEY,
                ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                colo TEXT NOT NULL,
                tls_ms INTEGER NOT NULL,
                exit_ip TEXT NOT NULL,
                fraud_score INTEGER NOT NULL,
                is_residential INTEGER NOT NULL,
                is_broadcast INTEGER NOT NULL,
                real_country TEXT NOT NULL,
                asn INTEGER NOT NULL,
                org TEXT NOT NULL,
                is_self_exit INTEGER NOT NULL,
                ws_ok INTEGER NOT NULL,
                uploaded INTEGER NOT NULL,
                found_at INTEGER NOT NULL,
                cf_shield_blocked INTEGER NOT NULL DEFAULT 0,
                is_new_discovery INTEGER NOT NULL DEFAULT 0
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            runCatching {
                db.execSQL("ALTER TABLE scan_results ADD COLUMN cf_shield_blocked INTEGER NOT NULL DEFAULT 0")
            }
            runCatching {
                db.execSQL("ALTER TABLE scan_results ADD COLUMN is_new_discovery INTEGER NOT NULL DEFAULT 0")
            }
        }
    }

    // region ASN prefix cache (7-day TTL)

    fun getCachedAsnPrefixes(asn: Int, nowMs: Long = System.currentTimeMillis()): List<String>? {
        synchronized(dbLock) {
            val db = readableDatabase
            db.rawQuery(
                "SELECT prefixes, fetched_at FROM asn_prefix_cache WHERE asn = ?",
                arrayOf(asn.toString())
            ).use { cursor ->
                if (!cursor.moveToFirst()) return null
                val raw = cursor.getString(0).orEmpty()
                val fetchedAt = cursor.getLong(1)
                if (nowMs - fetchedAt > ASN_CACHE_TTL_MS) {
                    return null
                }
                return raw.split('\n').map { it.trim() }.filter { it.isNotEmpty() }
            }
        }
    }

    fun putCachedAsnPrefixes(asn: Int, prefixes: List<String>, nowMs: Long = System.currentTimeMillis()) {
        synchronized(dbLock) {
            val db = writableDatabase
            val cv = ContentValues().apply {
                put("asn", asn)
                put("prefixes", prefixes.joinToString("\n"))
                put("fetched_at", nowMs)
            }
            db.insertWithOnConflict("asn_prefix_cache", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
        }
    }

    // endregion

    // region 30-day IP cooldown & 35-day auto prune

    fun pruneExpiredScannedIps(nowMs: Long = System.currentTimeMillis()): Int {
        val cutoff = nowMs - SCANNED_PRUNE_TTL_MS
        synchronized(dbLock) {
            val db = writableDatabase
            return db.delete("scanned_ips", "scanned_at < ?", arrayOf(cutoff.toString()))
        }
    }

    fun getCooldownIps(nowMs: Long = System.currentTimeMillis()): Set<String> {
        val cutoff = nowMs - SCANNED_COOLDOWN_TTL_MS
        synchronized(dbLock) {
            val db = readableDatabase
            val set = HashSet<String>()
            db.rawQuery(
                "SELECT ip FROM scanned_ips WHERE scanned_at >= ?",
                arrayOf(cutoff.toString())
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    set.add(cursor.getString(0))
                }
            }
            return set
        }
    }

    fun getCooldownIpCount(nowMs: Long = System.currentTimeMillis()): Int {
        val cutoff = nowMs - SCANNED_COOLDOWN_TTL_MS
        synchronized(dbLock) {
            val db = readableDatabase
            db.rawQuery(
                "SELECT COUNT(*) FROM scanned_ips WHERE scanned_at >= ?",
                arrayOf(cutoff.toString())
            ).use { cursor ->
                return if (cursor.moveToFirst()) cursor.getInt(0) else 0
            }
        }
    }

    fun markIpsScanned(ips: Collection<String>, nowMs: Long = System.currentTimeMillis()) {
        if (ips.isEmpty()) return
        synchronized(dbLock) {
            val db = writableDatabase
            db.beginTransaction()
            try {
                db.compileStatement(
                    "INSERT OR REPLACE INTO scanned_ips (ip, scanned_at) VALUES (?, ?)"
                ).use { stmt ->
                    for (ip in ips) {
                        stmt.clearBindings()
                        stmt.bindString(1, ip)
                        stmt.bindLong(2, nowMs)
                        stmt.executeInsert()
                    }
                }
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
    }

    fun clearCooldownCache() {
        synchronized(dbLock) {
            writableDatabase.delete("scanned_ips", null, null)
        }
    }

    // endregion

    // region Scan checkpoint (resume support)

    fun saveCheckpoint(state: CheckpointState) {
        val remainingPayload = state.remaining.map { ep ->
            mapOf("ip" to ep.ip, "port" to ep.port, "asn" to ep.sourceAsn)
        }
        val statsPayload = mapOf(
            "scannedCount" to state.scannedCount,
            "totalPlanned" to state.totalPlanned,
            "hitCount" to state.hitCount,
            "residentialCount" to state.residentialCount,
            "selfExitBlockedCount" to state.selfExitBlockedCount
        )
        val remainingJson = MiniJson.encode(remainingPayload)
        val statsJson = MiniJson.encode(statsPayload)

        synchronized(dbLock) {
            val db = writableDatabase
            val cv = ContentValues().apply {
                put("id", CHECKPOINT_ROW_ID)
                put("region_id", state.regionId)
                put("profile", state.profile.name)
                put("remaining_json", remainingJson)
                put("stats_json", statsJson)
                put("updated_at", state.updatedAt)
            }
            db.insertWithOnConflict("scan_checkpoint", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
        }
    }

    @Suppress("UNCHECKED_CAST")
    fun loadCheckpoint(): CheckpointState? {
        synchronized(dbLock) {
            val db = readableDatabase
            db.rawQuery(
                "SELECT region_id, profile, remaining_json, stats_json, updated_at FROM scan_checkpoint WHERE id = ?",
                arrayOf(CHECKPOINT_ROW_ID.toString())
            ).use { cursor ->
                if (!cursor.moveToFirst()) return null
                val regionId = cursor.getString(0)
                val profile = ScanProfile.fromName(cursor.getString(1))
                val remainingJson = cursor.getString(2)
                val statsJson = cursor.getString(3)
                val updatedAt = cursor.getLong(4)

                val remainingRaw = MiniJson.parseArray(remainingJson).orEmpty()
                val remaining = ArrayList<CandidateEndpoint>(remainingRaw.size)
                for (item in remainingRaw) {
                    val obj = item as? Map<String, Any?> ?: continue
                    val ip = obj.stringOrNull("ip") ?: continue
                    val port = obj.intOrNull("port") ?: 443
                    val asn = obj.intOrNull("asn") ?: 0
                    remaining.add(CandidateEndpoint(ip, port, asn))
                }
                if (remaining.isEmpty()) return null

                val stats = MiniJson.parseObject(statsJson).orEmpty()
                return CheckpointState(
                    regionId = regionId,
                    profile = profile,
                    remaining = remaining,
                    scannedCount = stats.intOrNull("scannedCount") ?: 0,
                    totalPlanned = stats.intOrNull("totalPlanned") ?: remaining.size,
                    hitCount = stats.intOrNull("hitCount") ?: 0,
                    residentialCount = stats.intOrNull("residentialCount") ?: 0,
                    selfExitBlockedCount = stats.intOrNull("selfExitBlockedCount") ?: 0,
                    updatedAt = updatedAt
                )
            }
        }
    }

    fun hasCheckpoint(): Boolean {
        synchronized(dbLock) {
            readableDatabase.rawQuery(
                "SELECT 1 FROM scan_checkpoint WHERE id = ? LIMIT 1",
                arrayOf(CHECKPOINT_ROW_ID.toString())
            ).use { cursor ->
                return cursor.moveToFirst()
            }
        }
    }

    fun clearCheckpoint() {
        synchronized(dbLock) {
            writableDatabase.delete("scan_checkpoint", null, null)
        }
    }

    // endregion

    // region Scan results

    fun upsertResult(hit: HitResult) {
        synchronized(dbLock) {
            val db = writableDatabase
            val cv = ContentValues().apply {
                put("endpoint", hit.endpoint)
                put("ip", hit.ip)
                put("port", hit.port)
                put("colo", hit.colo)
                put("tls_ms", hit.tlsMs)
                put("exit_ip", hit.exitIp)
                put("fraud_score", hit.fraudScore)
                put("is_residential", if (hit.isResidential) 1 else 0)
                put("is_broadcast", if (hit.isBroadcast) 1 else 0)
                put("real_country", hit.realCountry)
                put("asn", hit.asn)
                put("org", hit.org)
                put("is_self_exit", if (hit.isSelfExit) 1 else 0)
                put("ws_ok", if (hit.wsOk) 1 else 0)
                put("uploaded", if (hit.uploaded) 1 else 0)
                put("found_at", hit.foundAt)
                put("cf_shield_blocked", if (hit.cfShieldBlocked) 1 else 0)
                put("is_new_discovery", if (hit.isNewDiscovery) 1 else 0)
            }
            db.insertWithOnConflict("scan_results", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
        }
    }

    fun getAllResults(maxTlsMs: Int = ProbeParser.DEFAULT_MAX_TLS_MS): List<HitResult> {
        synchronized(dbLock) {
            val db = readableDatabase
            val list = ArrayList<HitResult>()
            db.rawQuery(
                """
                SELECT ip, port, colo, tls_ms, exit_ip, fraud_score,
                       is_residential, is_broadcast, real_country, asn, org,
                       is_self_exit, ws_ok, uploaded, found_at,
                       cf_shield_blocked, is_new_discovery
                FROM scan_results
                """.trimIndent(),
                null
            ).use { c ->
                while (c.moveToNext()) {
                    list.add(
                        HitResult(
                            ip = c.getString(0),
                            port = c.getInt(1),
                            colo = c.getString(2),
                            tlsMs = c.getInt(3),
                            exitIp = c.getString(4),
                            fraudScore = c.getInt(5),
                            isResidential = c.getInt(6) != 0,
                            isBroadcast = c.getInt(7) != 0,
                            realCountry = c.getString(8),
                            asn = c.getInt(9),
                            org = c.getString(10),
                            isSelfExit = c.getInt(11) != 0,
                            wsOk = c.getInt(12) != 0,
                            uploaded = c.getInt(13) != 0,
                            foundAt = c.getLong(14),
                            cfShieldBlocked = c.getInt(15) != 0,
                            isNewDiscovery = c.getInt(16) != 0
                        )
                    )
                }
            }
            return ProbeParser.sortHits(list, maxTlsMs = maxTlsMs)
        }
    }

    fun markUploaded(endpoints: Collection<String>) {
        if (endpoints.isEmpty()) return
        synchronized(dbLock) {
            val db = writableDatabase
            db.beginTransaction()
            try {
                db.compileStatement("UPDATE scan_results SET uploaded = 1 WHERE endpoint = ?").use { stmt ->
                    for (ep in endpoints) {
                        stmt.clearBindings()
                        stmt.bindString(1, ep)
                        stmt.executeUpdateDelete()
                    }
                }
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
        }
    }

    fun clearResults() {
        synchronized(dbLock) {
            writableDatabase.delete("scan_results", null, null)
        }
    }

    /**
     * Automatically clears previously synced or rejected hits before a fresh scan
     * while preserving valid unuploaded hits.
     */
    fun pruneStaleResultsBeforeNewScan() {
        synchronized(dbLock) {
            writableDatabase.delete(
                "scan_results",
                "uploaded = 1 OR is_self_exit = 1 OR cf_shield_blocked = 1",
                null
            )
        }
    }

    // endregion

    companion object {
        private const val DB_NAME = "cf_edge_scanner.db"
        private const val DB_VERSION = 2
        private const val CHECKPOINT_ROW_ID = 1

        const val ASN_CACHE_TTL_MS = 7L * 24L * 3600L * 1000L
        const val SCANNED_COOLDOWN_TTL_MS = 30L * 24L * 3600L * 1000L
        const val SCANNED_PRUNE_TTL_MS = 35L * 24L * 3600L * 1000L

        @Volatile
        private var instance: ScannerDatabase? = null

        fun getInstance(context: Context): ScannerDatabase {
            return instance ?: synchronized(this) {
                instance ?: ScannerDatabase(context).also { instance = it }
            }
        }
    }
}
