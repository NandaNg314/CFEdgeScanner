@file:Suppress("DEPRECATION")

package io.github.cfedgescanner.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import io.github.cfedgescanner.BuildConfig
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.model.ImportConfigResult
import io.github.cfedgescanner.model.PresetCatalog
import io.github.cfedgescanner.model.ProbeMode
import io.github.cfedgescanner.model.ScanConfig
import io.github.cfedgescanner.model.ScanProfile

/**
 * Manages standard preferences and hardware-backed encrypted credentials.
 * Worker URL and Bearer Token are strictly persisted in EncryptedSharedPreferences;
 * if Android KeyStore fails, an explicit error state is surfaced and credentials are
 * NEVER downgraded to plaintext SharedPreferences.
 * 偏好设置与加密凭据管理器：Worker URL 与 Token 严格存于 EncryptedSharedPreferences，
 * KeyStore 异常时仅提示降级不可保存，绝不回退明文落盘。
 */
class SecureSettingsStore private constructor(context: Context) {

    private val appContext = context.applicationContext
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Volatile
    var secureStorageAvailable: Boolean = false
        private set

    @Volatile
    var secureStorageError: String? = null
        private set

    private val securePrefs: SharedPreferences? = createEncryptedPrefs()

    init {
        if (BuildConfig.IS_PERSONAL_EDITION) {
            consumeBootstrapFileIfPresent()
        }
    }

    /**
     * One-time secure import for Personal edition provisioning (files/bootstrap_import.json).
     * Writes credentials strictly to EncryptedSharedPreferences and deletes the file in finally.
     */
    fun consumeBootstrapFileIfPresent(): Boolean {
        if (!BuildConfig.IS_PERSONAL_EDITION) return false
        val file = java.io.File(appContext.filesDir, BOOTSTRAP_FILE_NAME)
        if (!file.isFile) return false
        return try {
            val raw = file.readText(Charsets.UTF_8)
            val parsed = parseImportConfigJson(raw) ?: return false
            val saved = applyImportConfig(parsed)
            val obj = io.github.cfedgescanner.core.MiniJson.parseObject(raw)
            val autoUp = obj?.get("autoUpload") as? Boolean
            if (autoUp != null) setAutoUploadOnFinish(autoUp)
            saved
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { file.delete() }
        }
    }

    @Volatile
    private var cachedPoolContext: Triple<Int, Set<String>, List<String>>? = null

    @Volatile
    private var cachedPoolCidrsByRegion: Map<String, List<String>>? = null

    fun savePoolContextCache(
        poolCount: Int,
        poolIps: Set<String>,
        poolCidrs: List<String>,
        poolCidrsByRegion: Map<String, List<String>> = emptyMap()
    ) {
        if (!BuildConfig.IS_PERSONAL_EDITION) return
        val ipsCopy = poolIps.toSet()
        val cidrsCopy = poolCidrs.toList()
        val regionCopy = poolCidrsByRegion.mapValues { it.value.toList() }
        cachedPoolContext = Triple(poolCount, ipsCopy, cidrsCopy)
        cachedPoolCidrsByRegion = regionCopy
        runCatching {
            val payload = io.github.cfedgescanner.core.MiniJson.encode(
                mapOf(
                    "pool_count" to poolCount,
                    "pool_ips" to ipsCopy.toList(),
                    "pool_cidrs" to cidrsCopy,
                    "pool_cidrs_by_region" to regionCopy,
                    "updated_at" to System.currentTimeMillis()
                )
            )
            java.io.File(appContext.filesDir, POOL_CONTEXT_CACHE_FILE).writeText(payload, Charsets.UTF_8)
        }
    }

    @Suppress("UNCHECKED_CAST")
    fun loadPoolContextCache(): Triple<Int, Set<String>, List<String>> {
        if (!BuildConfig.IS_PERSONAL_EDITION) return Triple(0, emptySet(), emptyList())
        cachedPoolContext?.let { return it }
        val file = java.io.File(appContext.filesDir, POOL_CONTEXT_CACHE_FILE)
        val loaded = if (!file.isFile) {
            Triple(0, emptySet(), emptyList())
        } else {
            runCatching {
                val obj = io.github.cfedgescanner.core.MiniJson.parseObject(file.readText(Charsets.UTF_8))
                    ?: return@runCatching Triple(0, emptySet<String>(), emptyList<String>())
                val count = (obj["pool_count"] as? Number)?.toInt() ?: 0
                val ips = (obj["pool_ips"] as? List<*>)?.mapNotNull { it as? String }?.toSet().orEmpty()
                val cidrs = (obj["pool_cidrs"] as? List<*>)?.mapNotNull { it as? String }.orEmpty()
                Triple(count, ips, cidrs)
            }.getOrDefault(Triple(0, emptySet(), emptyList()))
        }
        cachedPoolContext = loaded
        return loaded
    }

    fun loadPoolCidrsByRegion(): Map<String, List<String>> {
        if (!BuildConfig.IS_PERSONAL_EDITION) return emptyMap()
        cachedPoolCidrsByRegion?.let { return it }
        val file = java.io.File(appContext.filesDir, POOL_CONTEXT_CACHE_FILE)
        val loaded = if (!file.isFile) {
            emptyMap()
        } else {
            runCatching {
                val obj = io.github.cfedgescanner.core.MiniJson.parseObject(file.readText(Charsets.UTF_8))
                    ?: return@runCatching emptyMap<String, List<String>>()
                val byRegion = obj["pool_cidrs_by_region"] as? Map<*, *>
                    ?: return@runCatching emptyMap<String, List<String>>()
                val result = HashMap<String, List<String>>()
                for ((k, v) in byRegion) {
                    val key = (k as? String)?.trim()?.uppercase().orEmpty()
                    if (key.isEmpty()) continue
                    val list = (v as? List<*>)
                        ?.mapNotNull { (it as? String)?.trim()?.takeIf { s -> s.contains('/') } }
                        .orEmpty()
                    if (list.isNotEmpty()) {
                        result[key] = list
                    }
                }
                result
            }.getOrDefault(emptyMap())
        }
        cachedPoolCidrsByRegion = loaded
        return loaded
    }

    @Suppress("DEPRECATION")
    private fun createEncryptedPrefs(): SharedPreferences? {
        return try {
            val masterKey = MasterKey.Builder(appContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            val encrypted = EncryptedSharedPreferences.create(
                appContext,
                SECURE_PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
            )
            secureStorageAvailable = true
            secureStorageError = null
            encrypted
        } catch (t: Throwable) {
            secureStorageAvailable = false
            secureStorageError = t.message ?: t.javaClass.simpleName
            null
        }
    }

    fun getSelectedRegionId(): String =
        prefs.getString(KEY_REGION_ID, PresetCatalog.REGION_SG) ?: PresetCatalog.REGION_SG

    fun setSelectedRegionId(regionId: String) {
        prefs.edit().putString(KEY_REGION_ID, regionId).apply()
    }

    fun getSelectedRegionIds(): List<String> =
        PresetCatalog.parseSelectedRegionIds(getSelectedRegionId())

    fun setSelectedRegionIds(ids: Collection<String>) {
        setSelectedRegionId(PresetCatalog.serializeRegionIds(ids))
    }

    fun getScanProfile(): ScanProfile =
        ScanProfile.fromName(prefs.getString(KEY_SCAN_PROFILE, ScanProfile.GENTLE.name))

    fun setScanProfile(profile: ScanProfile) {
        prefs.edit().putString(KEY_SCAN_PROFILE, profile.name).apply()
    }

    fun getProbeMode(): ProbeMode =
        ProbeMode.fromName(prefs.getString(KEY_PROBE_MODE, BuildConfig.DEFAULT_PROBE_MODE))

    fun setProbeMode(mode: ProbeMode) {
        prefs.edit().putString(KEY_PROBE_MODE, mode.name).apply()
    }

    fun getSniHost(): String =
        prefs.getString(KEY_SNI_HOST, BuildConfig.DEFAULT_SNI_HOST)
            ?.trim()
            .orEmpty()

    fun setSniHost(host: String): Boolean {
        val clean = host.trim()
        if (clean.isNotEmpty() && !ProbeParser.isSafeSniHost(clean)) return false
        prefs.edit().putString(KEY_SNI_HOST, clean).apply()
        return true
    }

    fun getProbePath(): String {
        val raw = prefs.getString(KEY_PROBE_PATH, BuildConfig.DEFAULT_PROBE_PATH)?.trim().orEmpty()
        val normalized = if (raw.isEmpty()) "/cdn-cgi/trace" else if (raw.startsWith("/")) raw else "/$raw"
        return if (ProbeParser.isSafeProbePath(normalized)) normalized else "/cdn-cgi/trace"
    }

    fun setProbePath(path: String): Boolean {
        val clean = path.trim().let {
            if (it.isEmpty()) "/cdn-cgi/trace" else if (it.startsWith("/")) it else "/$it"
        }
        if (!ProbeParser.isSafeProbePath(clean)) return false
        prefs.edit().putString(KEY_PROBE_PATH, clean).apply()
        return true
    }

    fun getExpectStatus(): Int =
        prefs.getInt(KEY_EXPECT_STATUS, BuildConfig.DEFAULT_EXPECT_STATUS).coerceIn(100, 599)

    fun setExpectStatus(status: Int) {
        prefs.edit().putInt(KEY_EXPECT_STATUS, status.coerceIn(100, 599)).apply()
    }

    fun getExpectHeader(): String =
        prefs.getString(KEY_EXPECT_HEADER, BuildConfig.DEFAULT_EXPECT_HEADER)?.trim().orEmpty()

    fun setExpectHeader(header: String) {
        prefs.edit().putString(KEY_EXPECT_HEADER, header.trim()).apply()
    }

    fun isWsProbeEnabled(): Boolean = prefs.getBoolean(KEY_ENABLE_WS_PROBE_V120, true)

    fun setWsProbeEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_ENABLE_WS_PROBE_V120, enabled).apply()
    }

    fun getMaxTlsMs(): Int =
        ProbeParser.normalizeMaxTlsMs(prefs.getInt(KEY_MAX_TLS_MS, ProbeParser.DEFAULT_MAX_TLS_MS))

    fun setMaxTlsMs(maxTlsMs: Int) {
        prefs.edit().putInt(KEY_MAX_TLS_MS, ProbeParser.normalizeMaxTlsMs(maxTlsMs)).apply()
    }

    fun getMaxUploadRisk(): Int =
        ProbeParser.normalizeMaxUploadRisk(prefs.getInt(KEY_MAX_UPLOAD_RISK, ProbeParser.DEFAULT_MAX_UPLOAD_RISK))

    fun setMaxUploadRisk(maxRisk: Int) {
        prefs.edit().putInt(KEY_MAX_UPLOAD_RISK, ProbeParser.normalizeMaxUploadRisk(maxRisk)).apply()
    }

    fun isStrictRegionMatch(): Boolean = prefs.getBoolean(KEY_STRICT_REGION_MATCH, true)

    fun setStrictRegionMatch(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_STRICT_REGION_MATCH, enabled).apply()
    }

    fun getNormalPorts(): List<Int> {
        val raw = prefs.getString(KEY_NORMAL_PORTS, PresetCatalog.DEFAULT_NORMAL_PORTS.joinToString(","))
            .orEmpty()
        val parsed = raw.split(',')
            .mapNotNull { it.trim().toIntOrNull() }
            .filter { it in 1..65535 }
            .distinct()
        return if (443 in parsed) {
            listOf(443) + parsed.filter { it != 443 }
        } else {
            listOf(443) + parsed
        }
    }

    fun setNormalPorts(ports: List<Int>) {
        val clean = (listOf(443) + ports.filter { it in 1..65535 }).distinct()
        prefs.edit().putString(KEY_NORMAL_PORTS, clean.joinToString(",")).apply()
    }

    fun getCustomRawTargets(): String = prefs.getString(KEY_CUSTOM_TARGETS, "").orEmpty()

    fun setCustomRawTargets(raw: String) {
        prefs.edit().putString(KEY_CUSTOM_TARGETS, raw).apply()
    }

    fun isOnlyCleanUpload(): Boolean = prefs.getBoolean(KEY_ONLY_CLEAN_UPLOAD, true)

    fun setOnlyCleanUpload(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_ONLY_CLEAN_UPLOAD, enabled).apply()
    }

    fun isOnlyResidentialUpload(): Boolean = prefs.getBoolean(KEY_ONLY_RESIDENTIAL_UPLOAD, false)

    fun setOnlyResidentialUpload(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_ONLY_RESIDENTIAL_UPLOAD, enabled).apply()
    }

    fun isAutoUploadOnFinish(): Boolean =
        prefs.getBoolean(KEY_AUTO_UPLOAD_FINISH, BuildConfig.DEFAULT_AUTO_UPLOAD)

    fun setAutoUploadOnFinish(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AUTO_UPLOAD_FINISH, enabled).apply()
    }

    fun isCfShieldEnabled(): Boolean =
        prefs.getBoolean(KEY_ENABLE_CF_SHIELD, BuildConfig.DEFAULT_CF_SHIELD)

    fun setCfShieldEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_ENABLE_CF_SHIELD, enabled).apply()
    }

    fun isIncludeCfOfficial(): Boolean = prefs.getBoolean(KEY_INCLUDE_CF_OFFICIAL, false)

    fun setIncludeCfOfficial(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_INCLUDE_CF_OFFICIAL, enabled).apply()
    }

    fun getLanguageTag(): String = prefs.getString(KEY_LANGUAGE_TAG, LANG_SYSTEM) ?: LANG_SYSTEM

    fun setLanguageTag(tag: String) {
        val valid = when (tag) {
            LANG_EN, LANG_ZH_CN -> tag
            else -> LANG_SYSTEM
        }
        prefs.edit().putString(KEY_LANGUAGE_TAG, valid).apply()
    }

    fun getThemeMode(): String = prefs.getString(KEY_THEME_MODE, THEME_SYSTEM) ?: THEME_SYSTEM

    fun setThemeMode(mode: String) {
        val valid = when (mode) {
            THEME_LIGHT, THEME_DARK -> mode
            else -> THEME_SYSTEM
        }
        prefs.edit().putString(KEY_THEME_MODE, valid).apply()
    }

    fun applySavedThemeMode() {
        applyThemeMode(getThemeMode())
    }

    /**
     * Reads Worker URL from EncryptedSharedPreferences, falling back to non-secret
     * BuildConfig.DEFAULT_WORKER_URL only before the user explicitly sets or clears it.
     */
    fun getWorkerUrl(): String {
        val overridden = prefs.getBoolean(KEY_WORKER_URL_OVERRIDDEN, false)
        val stored = securePrefs?.getString(KEY_SECURE_WORKER_URL, null)?.trim()
        if (!stored.isNullOrEmpty()) return stored.trimEnd('/')
        if (overridden) return ""
        return BuildConfig.DEFAULT_WORKER_URL.trim().trimEnd('/')
    }

    /**
     * Saves Worker URL strictly into EncryptedSharedPreferences.
     * Rejects non-HTTPS/malformed URIs and returns false if KeyStore is unavailable.
     */
    fun setWorkerUrl(url: String): Boolean {
        val clean = url.trim().trimEnd('/')
        if (clean.isNotEmpty() && !ProbeParser.isSafeWorkerUrl(clean)) return false
        val sp = securePrefs ?: return false
        sp.edit().putString(KEY_SECURE_WORKER_URL, clean).apply()
        prefs.edit().putBoolean(KEY_WORKER_URL_OVERRIDDEN, true).apply()
        return true
    }

    /**
     * Reads Bearer Token strictly from EncryptedSharedPreferences (never hardcoded, never plaintext).
     */
    fun getBearerToken(): String {
        return securePrefs?.getString(KEY_SECURE_TOKEN, "")?.trim().orEmpty()
    }

    /**
     * Saves Bearer Token strictly into EncryptedSharedPreferences.
     * Rejects whitespace/control chars (CRLF injection guard) and returns false if KeyStore is unavailable.
     */
    fun setBearerToken(token: String): Boolean {
        val clean = token.trim()
        if (clean.isNotEmpty() && !ProbeParser.isSafeBearerToken(clean)) return false
        val sp = securePrefs ?: return false
        sp.edit().putString(KEY_SECURE_TOKEN, clean).apply()
        return true
    }

    /**
     * Reads optional ProxyCheck API key strictly from EncryptedSharedPreferences.
     */
    fun getProxyCheckApiKey(): String =
        securePrefs?.getString(KEY_SECURE_PROXYCHECK_KEY, "")?.trim().orEmpty()

    /**
     * Saves optional ProxyCheck API key strictly into EncryptedSharedPreferences.
     * Rejects whitespace/control chars and returns false if KeyStore is unavailable.
     */
    fun setProxyCheckApiKey(apiKey: String): Boolean {
        val clean = apiKey.trim()
        if (clean.isNotEmpty() && !ProbeParser.isSafeBearerToken(clean)) return false
        val sp = securePrefs ?: return false
        sp.edit().putString(KEY_SECURE_PROXYCHECK_KEY, clean).apply()
        return true
    }

    fun hasWorkerCredentials(): Boolean =
        ProbeParser.isSafeWorkerUrl(getWorkerUrl()) && ProbeParser.isSafeBearerToken(getBearerToken())

    /**
     * Imports JSON configuration (workerUrl, token, and optional probe overrides).
     * Returns true if credentials (when present) were securely saved.
     */
    fun applyImportConfig(parsed: ImportConfigResult): Boolean {
        var credSaved = true
        if (parsed.workerUrl != null) {
            if (!setWorkerUrl(parsed.workerUrl)) credSaved = false
        }
        if (parsed.token != null) {
            if (!setBearerToken(parsed.token)) credSaved = false
        }
        if (parsed.proxyCheckKey != null) {
            if (!setProxyCheckApiKey(parsed.proxyCheckKey)) credSaved = false
        }
        if (parsed.onlyCleanUpload != null) {
            setOnlyCleanUpload(parsed.onlyCleanUpload)
        }
        if (parsed.sniHost != null) {
            setSniHost(parsed.sniHost)
        }
        if (parsed.probePath != null) {
            setProbePath(parsed.probePath)
        }
        if (parsed.expectStatus != null) {
            setExpectStatus(parsed.expectStatus)
        }
        if (parsed.expectHeader != null) {
            setExpectHeader(parsed.expectHeader)
        }
        if (parsed.includeCfOfficial != null) {
            setIncludeCfOfficial(parsed.includeCfOfficial)
        }
        if (parsed.maxTlsMs != null) {
            setMaxTlsMs(parsed.maxTlsMs)
        }
        if (parsed.maxUploadRisk != null) {
            setMaxUploadRisk(parsed.maxUploadRisk)
        }
        if (parsed.strictRegionMatch != null) {
            setStrictRegionMatch(parsed.strictRegionMatch)
        }
        return credSaved
    }

    fun snapshotConfig(): ScanConfig = ScanConfig(
        regionId = getSelectedRegionId(),
        profile = getScanProfile(),
        probeMode = getProbeMode(),
        sniHost = getSniHost(),
        probePath = getProbePath(),
        expectStatus = getExpectStatus(),
        expectHeader = getExpectHeader(),
        enableWsProbe = isWsProbeEnabled(),
        normalPorts = getNormalPorts(),
        customRawTargets = getCustomRawTargets(),
        onlyCleanUpload = isOnlyCleanUpload(),
        onlyResidentialUpload = isOnlyResidentialUpload(),
        autoUploadOnFinish = isAutoUploadOnFinish(),
        languageTag = getLanguageTag(),
        includeCfOfficial = isIncludeCfOfficial(),
        maxTlsMs = getMaxTlsMs(),
        enableCfShield = isCfShieldEnabled(),
        proxyCheckApiKey = getProxyCheckApiKey(),
        maxUploadRisk = getMaxUploadRisk(),
        strictRegionMatch = isStrictRegionMatch()
    )

    companion object {
        private const val PREFS_NAME = "cf_edge_scanner_prefs"
        private const val SECURE_PREFS_NAME = "cf_edge_scanner_secure_prefs"

        private const val KEY_REGION_ID = "region_id"
        private const val KEY_SCAN_PROFILE = "scan_profile"
        private const val KEY_PROBE_MODE = "probe_mode"
        private const val KEY_SNI_HOST = "sni_host"
        private const val KEY_PROBE_PATH = "probe_path"
        private const val KEY_EXPECT_STATUS = "expect_status"
        private const val KEY_EXPECT_HEADER = "expect_header"
        private const val KEY_ENABLE_WS_PROBE_V120 = "enable_ws_probe_v120"
        private const val KEY_MAX_TLS_MS = "max_tls_ms"
        private const val KEY_MAX_UPLOAD_RISK = "max_upload_risk"
        private const val KEY_STRICT_REGION_MATCH = "strict_region_match"
        private const val KEY_NORMAL_PORTS = "normal_ports"
        private const val KEY_CUSTOM_TARGETS = "custom_raw_targets"
        private const val KEY_ONLY_CLEAN_UPLOAD = "only_clean_upload"
        private const val KEY_ONLY_RESIDENTIAL_UPLOAD = "only_residential_upload"
        private const val KEY_AUTO_UPLOAD_FINISH = "auto_upload_on_finish"
        private const val KEY_ENABLE_CF_SHIELD = "enable_cf_shield"
        private const val KEY_INCLUDE_CF_OFFICIAL = "include_cf_official"
        private const val BOOTSTRAP_FILE_NAME = "bootstrap_import.json"
        private const val POOL_CONTEXT_CACHE_FILE = "personal_pool_context.json"
        private const val KEY_LANGUAGE_TAG = "language_tag"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_WORKER_URL_OVERRIDDEN = "worker_url_overridden"

        private const val KEY_SECURE_WORKER_URL = "worker_url"
        private const val KEY_SECURE_TOKEN = "bearer_token"
        private const val KEY_SECURE_PROXYCHECK_KEY = "proxycheck_api_key"

        const val LANG_SYSTEM = "system"
        const val LANG_EN = "en"
        const val LANG_ZH_CN = "zh-CN"

        const val THEME_SYSTEM = "system"
        const val THEME_LIGHT = "light"
        const val THEME_DARK = "dark"

        fun applyThemeMode(mode: String) {
            val nightMode = when (mode) {
                THEME_LIGHT -> androidx.appcompat.app.AppCompatDelegate.MODE_NIGHT_NO
                THEME_DARK -> androidx.appcompat.app.AppCompatDelegate.MODE_NIGHT_YES
                else -> androidx.appcompat.app.AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
            }
            androidx.appcompat.app.AppCompatDelegate.setDefaultNightMode(nightMode)
        }

        fun parseImportConfigJson(jsonText: String): ImportConfigResult? =
            ProbeParser.parseImportConfigJson(jsonText)

        @Volatile
        private var instance: SecureSettingsStore? = null

        fun getInstance(context: Context): SecureSettingsStore {
            return instance ?: synchronized(this) {
                instance ?: SecureSettingsStore(context).also { instance = it }
            }
        }
    }
}
