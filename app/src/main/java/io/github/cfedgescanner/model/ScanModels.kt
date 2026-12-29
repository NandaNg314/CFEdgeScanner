package io.github.cfedgescanner.model

/**
 * Scanning speed and safety profile.
 * 扫描档位配置：默认温和低特征档，避免高频顺序探测与移动网络异常流量。
 */
enum class ScanProfile(
    val tcpConcurrency: Int,
    val tlsConcurrency: Int,
    val rateLimitPerSec: Double,
    val maxIps: Int,
    val stopOnHits: Int,
    val deepDivePerHit24: Int
) {
    GENTLE(
        tcpConcurrency = 20,
        tlsConcurrency = 10,
        rateLimitPerSec = 20.0,
        maxIps = 1500,
        stopOnHits = 20,
        deepDivePerHit24 = 0
    ),
    NORMAL(
        tcpConcurrency = 80,
        tlsConcurrency = 40,
        rateLimitPerSec = 0.0,
        maxIps = 6000,
        stopOnHits = 80,
        deepDivePerHit24 = 16
    );

    companion object {
        fun fromName(name: String?): ScanProfile =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: GENTLE
    }
}

/**
 * TLS HTTP probe verification mode.
 * TLS 探针验证模式：通用 trace 校验或自定义 HTTP 状态码/响应头校验。
 */
enum class ProbeMode {
    GENERIC_TRACE,
    CUSTOM_HTTP;

    companion object {
        fun fromName(name: String?): ProbeMode =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: GENERIC_TRACE
    }
}

enum class ScanPhase {
    IDLE,
    PREPARING,
    SCANNING,
    PAUSED_LOW_BATTERY,
    PAUSED_USER,
    UPLOADING,
    COMPLETED,
    ERROR
}

data class ScanConfig(
    val regionId: String,
    val profile: ScanProfile,
    val probeMode: ProbeMode,
    val sniHost: String,
    val probePath: String,
    val expectStatus: Int,
    val expectHeader: String,
    val enableWsProbe: Boolean,
    val normalPorts: List<Int>,
    val customRawTargets: String,
    val onlyCleanUpload: Boolean,
    val onlyResidentialUpload: Boolean,
    val autoUploadOnFinish: Boolean,
    val languageTag: String,
    val includeCfOfficial: Boolean = false,
    val maxTlsMs: Int = DEFAULT_MAX_TLS_MS,
    val enableCfShield: Boolean = false,
    val proxyCheckApiKey: String = "",
    val maxUploadRisk: Int = DEFAULT_MAX_UPLOAD_RISK,
    val strictRegionMatch: Boolean = true
) {
    companion object {
        const val DEFAULT_MAX_TLS_MS = 1200
        const val DEFAULT_MAX_UPLOAD_RISK = 30
    }
}

data class CandidateEndpoint(
    val ip: String,
    val port: Int,
    val sourceAsn: Int = 0
) {
    val key: String get() = "$ip:$port"
}

data class HitResult(
    val ip: String,
    val port: Int,
    val colo: String,
    val tlsMs: Int,
    val exitIp: String,
    val fraudScore: Int,
    val isResidential: Boolean,
    val isBroadcast: Boolean,
    val realCountry: String,
    val asn: Int,
    val org: String,
    val isSelfExit: Boolean,
    val wsOk: Boolean,
    val uploaded: Boolean = false,
    val foundAt: Long = System.currentTimeMillis(),
    val cfShieldBlocked: Boolean = false,
    val isNewDiscovery: Boolean = false
) {
    val endpoint: String get() = "$ip:$port"
    val isTrueResidential: Boolean get() = isResidential && !isBroadcast
    val isCfOfficial: Boolean get() = io.github.cfedgescanner.core.IpFilter.isCloudflareOfficial(ip)
    val isIpv6Exit: Boolean get() = io.github.cfedgescanner.core.ProbeParser.isIpv6Address(exitIp)
    val isDirectIpv4Exit: Boolean get() = exitIp.isNotBlank() && !isIpv6Exit
    fun isSlow(maxTlsMs: Int): Boolean = maxTlsMs > 0 && tlsMs > maxTlsMs
}

data class ScanProgress(
    val phase: ScanPhase = ScanPhase.IDLE,
    val regionId: String = PresetCatalog.REGION_SG,
    val profile: ScanProfile = ScanProfile.GENTLE,
    val scannedCount: Int = 0,
    val totalPlanned: Int = 0,
    val hitCount: Int = 0,
    val newDiscoveryCount: Int = 0,
    val residentialCount: Int = 0,
    val selfExitBlockedCount: Int = 0,
    val cfShieldBlockedCount: Int = 0,
    val slowSkippedCount: Int = 0,
    val regionMismatchSkippedCount: Int = 0,
    val unknownRiskCount: Int = 0,
    val maxTlsMs: Int = ScanConfig.DEFAULT_MAX_TLS_MS,
    val ratePerSec: Double = 0.0,
    val statusDetail: String = "",
    val hasCheckpoint: Boolean = false,
    val batteryPaused: Boolean = false,
    val lastUploadSummary: String = "",
    val selfPublicIp: String = ""
) {
    val isActive: Boolean
        get() = phase == ScanPhase.PREPARING || phase == ScanPhase.SCANNING || phase == ScanPhase.UPLOADING
}

data class QueueStatus(
    val configured: Boolean = false,
    val reachable: Boolean = false,
    val pendingCount: Int = 0,
    val totalReceived: Int = 0,
    val lastConsumedAt: String = "",
    val lastError: String = "",
    val checkedAt: Long = 0L,
    val poolCount: Int = 0,
    val poolIps: Set<String> = emptySet(),
    val poolCidrs: List<String> = emptyList(),
    val poolCidrsByRegion: Map<String, List<String>> = emptyMap()
)

data class ParsedCustomTargets(
    val asns: List<Int>,
    val cidrs: List<String>,
    val endpoints: List<CandidateEndpoint>
)

data class ImportConfigResult(
    val workerUrl: String?,
    val token: String?,
    val sniHost: String?,
    val probePath: String?,
    val expectStatus: Int?,
    val expectHeader: String?,
    val includeCfOfficial: Boolean? = null,
    val maxTlsMs: Int? = null,
    val proxyCheckKey: String? = null,
    val onlyCleanUpload: Boolean? = null,
    val maxUploadRisk: Int? = null,
    val strictRegionMatch: Boolean? = null
)

data class CheckpointState(
    val regionId: String,
    val profile: ScanProfile,
    val remaining: List<CandidateEndpoint>,
    val scannedCount: Int,
    val totalPlanned: Int,
    val hitCount: Int,
    val residentialCount: Int,
    val selfExitBlockedCount: Int,
    val updatedAt: Long
)
