package io.github.cfedgescanner.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import io.github.cfedgescanner.BuildConfig
import io.github.cfedgescanner.R
import io.github.cfedgescanner.core.IpFilter
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.core.SubnetSampler
import io.github.cfedgescanner.core.TokenBucketLimiter
import io.github.cfedgescanner.data.ScannerDatabase
import io.github.cfedgescanner.data.SecureSettingsStore
import io.github.cfedgescanner.model.CandidateEndpoint
import io.github.cfedgescanner.model.CheckpointState
import io.github.cfedgescanner.model.HitResult
import io.github.cfedgescanner.model.PresetCatalog
import io.github.cfedgescanner.model.QueueStatus
import io.github.cfedgescanner.model.ScanConfig
import io.github.cfedgescanner.model.ScanPhase
import io.github.cfedgescanner.model.ScanProfile
import io.github.cfedgescanner.model.ScanProgress
import io.github.cfedgescanner.net.AsnPrefixClient
import io.github.cfedgescanner.net.EdgeProbeEngine
import io.github.cfedgescanner.net.IngestClient
import io.github.cfedgescanner.net.PublicFeedClient
import io.github.cfedgescanner.net.UploadReport
import io.github.cfedgescanner.ui.MainActivity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Foreground keep-alive scanning service with dataSync type, bounded PARTIAL_WAKE_LOCK,
 * battery-level auto-pause (<20% unplugged in NORMAL profile), checkpoint persistence,
 * and automatic post-scan Worker upload.
 * 前台保活扫描服务：dataSync 类型、限时唤醒锁、低电量自动暂停存断点、双档并发调度与扫完自动上传。
 */
class ScanForegroundService : Service() {

    private enum class StopReason {
        NONE,
        USER,
        LOW_BATTERY,
        HIT_TARGET_REACHED
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var database: ScannerDatabase
    private lateinit var settings: SecureSettingsStore
    private lateinit var asnClient: AsnPrefixClient
    private lateinit var feedClient: PublicFeedClient
    private val probeEngine = EdgeProbeEngine()
    private val ingestClient = IngestClient()

    @Volatile
    private var wakeLock: PowerManager.WakeLock? = null
    private var scanJob: Job? = null
    @Volatile
    private var activeProfile: ScanProfile = ScanProfile.GENTLE
    private val stopReason = AtomicReference(StopReason.NONE)
    private val batteryReceiverRegistered = AtomicBoolean(false)

    private val batteryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != Intent.ACTION_BATTERY_CHANGED) return
            if (activeProfile != ScanProfile.NORMAL) return
            if (isBatteryTooLowUnplugged(intent)) {
                triggerLowBatteryPause()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        activeService = this
        database = ScannerDatabase.getInstance(this)
        settings = SecureSettingsStore.getInstance(this)
        asnClient = AsnPrefixClient(database)
        feedClient = PublicFeedClient(this)
        ensureNotificationChannel()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_SCAN -> {
                promoteToForeground(getString(R.string.notif_preparing))
                startScanInternal(resumeCheckpoint = false)
            }
            ACTION_RESUME_SCAN -> {
                promoteToForeground(getString(R.string.notif_resuming))
                startScanInternal(resumeCheckpoint = true)
            }
            ACTION_STOP_SCAN -> {
                requestStopInternal(StopReason.USER)
            }
            else -> {
                if (scanJob?.isActive != true) {
                    stopSelf()
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopReason.compareAndSet(StopReason.NONE, StopReason.USER)
        scanJob?.cancel()
        unregisterBatteryMonitor()
        releaseWakeLockSafe()
        serviceScope.cancel()
        if (activeService === this) {
            activeService = null
        }
        super.onDestroy()
    }

    private fun startScanInternal(resumeCheckpoint: Boolean) {
        if (scanJob?.isActive == true) return
        stopReason.set(StopReason.NONE)

        val config = settings.snapshotConfig()
        val loadedCheckpoint = if (resumeCheckpoint) database.loadCheckpoint() else null
        val effectiveProfile = loadedCheckpoint?.profile ?: config.profile
        val effectiveRegion = loadedCheckpoint?.regionId ?: config.regionId
        activeProfile = effectiveProfile

        // Check battery before starting NORMAL profile
        if (effectiveProfile == ScanProfile.NORMAL && isCurrentBatteryTooLowUnplugged()) {
            _progressFlow.value = _progressFlow.value.copy(
                phase = ScanPhase.PAUSED_LOW_BATTERY,
                regionId = effectiveRegion,
                profile = effectiveProfile,
                batteryPaused = true,
                hasCheckpoint = database.hasCheckpoint(),
                statusDetail = getString(R.string.status_low_battery_paused)
            )
            stopForegroundAndSelf()
            return
        }

        acquireWakeLockSafe()
        registerBatteryMonitor()

        scanJob = serviceScope.launch {
            val workQueue = ConcurrentLinkedDeque<CandidateEndpoint>()
            val enqueuedKeys = ConcurrentHashMap.newKeySet<String>()
            val testedIps = ConcurrentHashMap.newKeySet<String>()
            val altPortsQueuedIps = ConcurrentHashMap.newKeySet<String>()
            val pendingCooldownIps = ConcurrentLinkedQueue<String>()
            val deepDiveHitsPerSubnet = ConcurrentHashMap<Long, AtomicInteger>()
            val deepDiveSweptFull = ConcurrentHashMap.newKeySet<Long>()
            val deepDiveAddedCount = AtomicInteger(0)

            val scannedCount = AtomicInteger(loadedCheckpoint?.scannedCount ?: 0)
            val totalPlanned = AtomicInteger(loadedCheckpoint?.totalPlanned ?: 0)
            val hitCount = AtomicInteger(loadedCheckpoint?.hitCount ?: 0)
            val newDiscoveryCount = AtomicInteger(0)
            val residentialCount = AtomicInteger(loadedCheckpoint?.residentialCount ?: 0)
            val selfExitBlocked = AtomicInteger(loadedCheckpoint?.selfExitBlockedCount ?: 0)
            val cfShieldBlockedCount = AtomicInteger(0)
            val slowSkipped = AtomicInteger(0)
            val regionMismatchSkipped = AtomicInteger(0)
            val unknownRiskCount = AtomicInteger(0)
            val effectivePreset = PresetCatalog.resolveCompositePreset(effectiveRegion)
            val effectiveRegionLabel = PresetCatalog.formatRegionLabel(effectiveRegion)
            val targetCountryCodes = effectivePreset.countryCodes
                .map { it.uppercase() }.toSet()
            val hitTargetReached = AtomicBoolean(false)
            val isUploadPhase = AtomicBoolean(false)
            val scanStartMs = AtomicLong(System.currentTimeMillis())
            val sessionScannedStart = scannedCount.get()
            val lastUiNotifyMs = AtomicLong(0L)
            val lastHitsUiEmitMs = AtomicLong(0L)
            val hitsDirty = AtomicBoolean(false)
            val hitsEmitGuard = Any()
            val liveHitsMap = ConcurrentHashMap<String, HitResult>()
            val lastCheckpointSavedAt = AtomicInteger(sessionScannedStart)
            var selfPublicIp = ""
            var feedIpsSnapshot: Set<String> = emptySet()
            val maxTlsMs = ProbeParser.effectiveMaxTlsMsForRegion(config.maxTlsMs, effectiveRegion)
            val altPorts = if (effectiveProfile == ScanProfile.NORMAL) {
                config.normalPorts.filter { it != 443 }
            } else {
                emptyList()
            }
            val deepDiveBudget = if (effectiveProfile == ScanProfile.NORMAL) 4000 else 300
            val deepDiveFirstBatch = if (effectiveProfile == ScanProfile.NORMAL) 48 else 12

            fun emitLiveHitsIfNeeded(force: Boolean = false) {
                val now = System.currentTimeMillis()
                if (!force && (!hitsDirty.get() || now - lastHitsUiEmitMs.get() < 500L)) return
                synchronized(hitsEmitGuard) {
                    val innerNow = System.currentTimeMillis()
                    if (!force && (!hitsDirty.get() || innerNow - lastHitsUiEmitMs.get() < 500L)) return
                    hitsDirty.set(false)
                    lastHitsUiEmitMs.set(innerNow)
                    _hitsFlow.value = ProbeParser.sortHits(liveHitsMap.values.toList(), maxTlsMs = maxTlsMs)
                }
            }

            fun flushCooldownBatch() {
                val batch = ArrayList<String>(128)
                while (true) {
                    val ip = pendingCooldownIps.poll() ?: break
                    batch.add(ip)
                }
                if (batch.isNotEmpty()) {
                    database.markIpsScanned(batch)
                }
            }

            fun saveCurrentCheckpoint() {
                val remaining = workQueue.toList()
                if (remaining.isEmpty()) {
                    database.clearCheckpoint()
                    return
                }
                database.saveCheckpoint(
                    CheckpointState(
                        regionId = effectiveRegion,
                        profile = effectiveProfile,
                        remaining = remaining,
                        scannedCount = scannedCount.get(),
                        totalPlanned = totalPlanned.get().coerceAtLeast(scannedCount.get() + remaining.size),
                        hitCount = hitCount.get(),
                        residentialCount = residentialCount.get(),
                        selfExitBlockedCount = selfExitBlocked.get(),
                        updatedAt = System.currentTimeMillis()
                    )
                )
            }

            fun computeRatePerSec(): Double {
                val elapsedSec = ((System.currentTimeMillis() - scanStartMs.get()).coerceAtLeast(250L)) / 1000.0
                val delta = (scannedCount.get() - sessionScannedStart).coerceAtLeast(0)
                return delta / elapsedSec
            }

            fun publishProgress(phase: ScanPhase, detail: String, forceNotif: Boolean = false) {
                val now = System.currentTimeMillis()
                val progress = ScanProgress(
                    phase = phase,
                    regionId = effectiveRegion,
                    profile = effectiveProfile,
                    scannedCount = scannedCount.get(),
                    totalPlanned = totalPlanned.get(),
                    hitCount = hitCount.get(),
                    newDiscoveryCount = newDiscoveryCount.get(),
                    residentialCount = residentialCount.get(),
                    selfExitBlockedCount = selfExitBlocked.get(),
                    cfShieldBlockedCount = cfShieldBlockedCount.get(),
                    slowSkippedCount = slowSkipped.get(),
                    regionMismatchSkippedCount = regionMismatchSkipped.get(),
                    unknownRiskCount = unknownRiskCount.get(),
                    maxTlsMs = maxTlsMs,
                    ratePerSec = if (phase == ScanPhase.SCANNING) computeRatePerSec() else 0.0,
                    statusDetail = detail,
                    hasCheckpoint = database.hasCheckpoint(),
                    batteryPaused = (phase == ScanPhase.PAUSED_LOW_BATTERY),
                    lastUploadSummary = _progressFlow.value.lastUploadSummary,
                    selfPublicIp = selfPublicIp
                )
                _progressFlow.value = progress

                if (forceNotif || now - lastUiNotifyMs.get() >= 700L) {
                    lastUiNotifyMs.set(now)
                    emitLiveHitsIfNeeded(force = false)
                    updateNotification(
                        getString(
                            R.string.notif_progress_format,
                            scannedCount.get(),
                            totalPlanned.get(),
                            hitCount.get(),
                            residentialCount.get()
                        )
                    )
                }
            }

            try {
                // Validate probe SNI host before scanning
                if (config.sniHost.isBlank()) {
                    publishProgress(
                        ScanPhase.ERROR,
                        getString(R.string.error_empty_sni_host),
                        forceNotif = true
                    )
                    return@launch
                }

                publishProgress(
                    ScanPhase.PREPARING,
                    getString(R.string.status_checking_self_ip),
                    forceNotif = true
                )

                // Prune >35d cooldown history at startup
                database.pruneExpiredScannedIps()
                selfPublicIp = probeEngine.fetchSelfPublicIp().orEmpty()

                val cooldownIps = database.getCooldownIps()
                testedIps.addAll(cooldownIps)

                if (loadedCheckpoint != null) {
                    val initialHits = database.getAllResults(maxTlsMs)
                    liveHitsMap.clear()
                    for (h in initialHits) liveHitsMap[h.endpoint] = h
                    for (ep in loadedCheckpoint.remaining) {
                        if (enqueuedKeys.add(ep.key)) {
                            workQueue.add(ep)
                        }
                    }
                    totalPlanned.set(
                        loadedCheckpoint.totalPlanned.coerceAtLeast(scannedCount.get() + workQueue.size)
                    )
                } else {
                    database.clearCheckpoint()
                    database.pruneStaleResultsBeforeNewScan()
                    val initialHits = database.getAllResults(maxTlsMs)
                    liveHitsMap.clear()
                    for (h in initialHits) liveHitsMap[h.endpoint] = h
                    _hitsFlow.value = initialHits
                    val endpoints = buildInitialWorkList(
                        config = config,
                        regionId = effectiveRegion,
                        profile = effectiveProfile,
                        cooldownIps = cooldownIps,
                        onStatus = { msg ->
                            publishProgress(ScanPhase.PREPARING, msg, forceNotif = true)
                        }
                    )
                    if (endpoints.isEmpty()) {
                        publishProgress(
                            ScanPhase.ERROR,
                            getString(R.string.error_no_candidates),
                            forceNotif = true
                        )
                        return@launch
                    }
                    for (ep in endpoints) {
                        if (enqueuedKeys.add(ep.key)) {
                            workQueue.add(ep)
                        }
                    }
                    totalPlanned.set(workQueue.size)
                }

                scanStartMs.set(System.currentTimeMillis())
                feedIpsSnapshot = feedClient.getCachedFeedIpsSet()
                publishProgress(
                    ScanPhase.SCANNING,
                    getString(R.string.status_scanning_region, effectiveRegionLabel),
                    forceNotif = true
                )

                val tcpSemaphore = Semaphore(effectiveProfile.tcpConcurrency)
                val tlsSemaphore = Semaphore(effectiveProfile.tlsConcurrency)
                val limiter = if (effectiveProfile.rateLimitPerSec > 0.0) {
                    TokenBucketLimiter(ratePerSec = effectiveProfile.rateLimitPerSec, jitterRatio = 0.25)
                } else {
                    null
                }

                coroutineScope {
                    val workerCount = effectiveProfile.tcpConcurrency.coerceIn(4, 80)
                    repeat(workerCount) {
                        launch(Dispatchers.IO) {
                            while (isActive && !hitTargetReached.get() && stopReason.get() == StopReason.NONE) {
                                val ep = workQueue.poll() ?: break

                                if (effectiveProfile == ScanProfile.GENTLE &&
                                    scannedCount.get() >= ScanProfile.GENTLE.maxIps
                                ) {
                                    break
                                }

                                limiter?.acquire()
                                if (!isActive || hitTargetReached.get() || stopReason.get() != StopReason.NONE) {
                                    // Re-queue untouched endpoint if stopped mid-flight
                                    workQueue.add(ep)
                                    break
                                }

                                val tcpMs = tcpSemaphore.withPermit {
                                    probeEngine.probeTcp(ep.ip, ep.port)
                                }

                                val done = scannedCount.incrementAndGet()
                                testedIps.add(ep.ip)
                                pendingCooldownIps.add(ep.ip)

                                if (tcpMs != null) {
                                    // Dynamic alternate-port probing ONLY for alive hosts (eliminates ~15k dead-IP timeouts)
                                    if (altPorts.isNotEmpty() && ep.port == 443 && altPortsQueuedIps.add(ep.ip)) {
                                        var altAdded = 0
                                        for (altPort in altPorts) {
                                            val altEp = CandidateEndpoint(ep.ip, altPort, ep.sourceAsn)
                                            if (enqueuedKeys.add(altEp.key)) {
                                                workQueue.addFirst(altEp)
                                                altAdded++
                                            }
                                        }
                                        if (altAdded > 0) totalPlanned.addAndGet(altAdded)
                                    }

                                    val tlsResult = tlsSemaphore.withPermit {
                                        probeEngine.probeTlsHttp(
                                            ip = ep.ip,
                                            port = ep.port,
                                            mode = config.probeMode,
                                            sniHost = config.sniHost,
                                            probePath = config.probePath,
                                            expectStatus = config.expectStatus,
                                            expectHeader = config.expectHeader
                                        )
                                    }

                                    if (tlsResult.ok) {
                                        // Enforce max TLS latency gate before early-stop, WS/IPPure/Shield probes, and saving
                                        if (maxTlsMs > 0 && tlsResult.tlsMs > maxTlsMs) {
                                            slowSkipped.incrementAndGet()
                                        } else {
                                            val wsOk = if (config.enableWsProbe) {
                                                tlsSemaphore.withPermit {
                                                    probeEngine.probeWebSocket(
                                                        ip = ep.ip,
                                                        port = ep.port,
                                                        sniHost = config.sniHost
                                                    )
                                                }
                                            } else {
                                                false
                                            }

                                            val cfShieldBlocked = if (config.enableCfShield) {
                                                tlsSemaphore.withPermit {
                                                    probeEngine.probeCfShieldBlocked(ep.ip, ep.port)
                                                }
                                            } else {
                                                false
                                            }

                                            val ippure = tlsSemaphore.withPermit {
                                                probeEngine.probeIppure(ep.ip, ep.port, selfPublicIp)
                                            }

                                            var exitIp = ippure?.exitIp.orEmpty()
                                            var fraudScore = ippure?.fraudScore ?: -1
                                            var isRes = ippure?.isResidential ?: false
                                            val isBcast = ippure?.isBroadcast ?: false
                                            var realCountry = ippure?.realCountry.orEmpty()
                                            var asn = ippure?.asn ?: ep.sourceAsn
                                            var org = ippure?.org.orEmpty()
                                            val isSelfExit = ippure?.isSelfExit ?: false

                                            // Secondary HTTPS purity check (proxycheck.io/v2) for IPv6 exits
                                            // where IPPure omits fraudScore or when IPPure timed out.
                                            if (!isSelfExit && fraudScore !in 0..100) {
                                                val pcScored = probeEngine.enrichWithProxyCheck(
                                                    ingressIp = ep.ip,
                                                    exitIp = exitIp,
                                                    existingIsResidential = isRes,
                                                    existingCountry = realCountry,
                                                    existingAsn = asn,
                                                    existingOrg = org,
                                                    proxyCheckApiKey = config.proxyCheckApiKey
                                                )
                                                if (pcScored != null) {
                                                    fraudScore = pcScored.fraudScore
                                                    isRes = pcScored.isResidential
                                                    if (realCountry.isBlank()) realCountry = pcScored.countryCode
                                                    if (asn <= 0) asn = pcScored.asn
                                                    if (org.isBlank()) org = pcScored.org
                                                }
                                            }

                                            if (!isSelfExit && realCountry.equals("KP", ignoreCase = true)) {
                                                regionMismatchSkipped.incrementAndGet()
                                                continue
                                            }
                                            val matchesRegion = ProbeParser.isTargetRegionExitMatch(
                                                realCountry = realCountry,
                                                targetCountries = targetCountryCodes
                                            )
                                            if (!isSelfExit && !matchesRegion && config.strictRegionMatch) {
                                                regionMismatchSkipped.incrementAndGet()
                                                continue
                                            }

                                            val isNewDiscovery = ep.ip !in feedIpsSnapshot &&
                                                !IpFilter.isCloudflareOfficial(ep.ip)

                                            val hit = HitResult(
                                                ip = ep.ip,
                                                port = ep.port,
                                                colo = tlsResult.colo,
                                                tlsMs = tlsResult.tlsMs,
                                                exitIp = exitIp,
                                                fraudScore = fraudScore,
                                                isResidential = isRes,
                                                isBroadcast = isBcast,
                                                realCountry = realCountry,
                                                asn = asn,
                                                org = org,
                                                isSelfExit = isSelfExit,
                                                wsOk = wsOk,
                                                uploaded = false,
                                                foundAt = System.currentTimeMillis(),
                                                cfShieldBlocked = cfShieldBlocked,
                                                isNewDiscovery = isNewDiscovery
                                            )

                                            database.upsertResult(hit)
                                            liveHitsMap[hit.endpoint] = hit
                                            hitsDirty.set(true)
                                            emitLiveHitsIfNeeded(force = false)

                                            if (hit.isSelfExit) {
                                                selfExitBlocked.incrementAndGet()
                                            } else if (hit.cfShieldBlocked) {
                                                cfShieldBlockedCount.incrementAndGet()
                                            } else {
                                                if (hit.fraudScore !in 0..100) {
                                                    unknownRiskCount.incrementAndGet()
                                                }
                                                val validHits = hitCount.incrementAndGet()
                                                if (hit.isNewDiscovery) {
                                                    newDiscoveryCount.incrementAndGet()
                                                }
                                                if (hit.isTrueResidential) {
                                                    residentialCount.incrementAndGet()
                                                }

                                                // GENTLE profile stops immediately at 20 valid fast hits
                                                if (effectiveProfile == ScanProfile.GENTLE &&
                                                    validHits >= ScanProfile.GENTLE.stopOnHits
                                                ) {
                                                    stopReason.compareAndSet(StopReason.NONE, StopReason.HIT_TARGET_REACHED)
                                                    hitTargetReached.set(true)
                                                }

                                                // Smart hot-/24 deep-dive at front of deque (independent budget!):
                                                // - 1st hit in /24 -> +12 (Gentle) or +48 (Normal) random neighbors
                                                // - 2nd distinct hit IP in /24 (Normal) -> sweep remaining full /24!
                                                // Never deep-dive cross-country /24 subnets when strictRegionMatch is enabled.
                                                val allowDeepDive = matchesRegion || !config.strictRegionMatch
                                                if (!hit.isCfOfficial && allowDeepDive && deepDiveAddedCount.get() < deepDiveBudget) {
                                                    val ipLong = IpFilter.parseIpv4ToLong(ep.ip)
                                                    if (ipLong != null) {
                                                        val subnet24 = ipLong ushr 8
                                                        val hitsIn24 = deepDiveHitsPerSubnet
                                                            .computeIfAbsent(subnet24) { AtomicInteger(0) }
                                                            .incrementAndGet()
                                                        val remainingBudget = deepDiveBudget - deepDiveAddedCount.get()
                                                        val targetBatch = when {
                                                            hitsIn24 == 1 -> minOf(deepDiveFirstBatch, remainingBudget)
                                                            effectiveProfile == ScanProfile.NORMAL &&
                                                                hitsIn24 >= 2 &&
                                                                deepDiveSweptFull.add(subnet24) ->
                                                                minOf(254, remainingBudget)
                                                            else -> 0
                                                        }
                                                        if (targetBatch > 0) {
                                                            val extras = SubnetSampler.sampleDeepDiveInSame24(
                                                                hitIp = ep.ip,
                                                                count = targetBatch,
                                                                excludedIps = testedIps,
                                                                allowCfOfficial = config.includeCfOfficial
                                                            )
                                                            var added = 0
                                                            for (extraIp in extras) {
                                                                val candidate = CandidateEndpoint(extraIp, 443, ep.sourceAsn)
                                                                if (enqueuedKeys.add(candidate.key)) {
                                                                    workQueue.addFirst(candidate)
                                                                    added++
                                                                }
                                                            }
                                                            if (added > 0) {
                                                                deepDiveAddedCount.addAndGet(added)
                                                                totalPlanned.addAndGet(added)
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                if (done % 50 == 0) {
                                    flushCooldownBatch()
                                }
                                if (done - lastCheckpointSavedAt.get() >= 100) {
                                    lastCheckpointSavedAt.set(done)
                                    saveCurrentCheckpoint()
                                }
                                publishProgress(
                                    ScanPhase.SCANNING,
                                    getString(R.string.status_scanning_region, effectiveRegionLabel),
                                    forceNotif = false
                                )
                            }
                        }
                    }
                }

                flushCooldownBatch()
                _hitsFlow.value = database.getAllResults(maxTlsMs)

                when (stopReason.get()) {
                    StopReason.LOW_BATTERY -> {
                        saveCurrentCheckpoint()
                        publishProgress(
                            ScanPhase.PAUSED_LOW_BATTERY,
                            getString(R.string.status_low_battery_paused),
                            forceNotif = true
                        )
                    }
                    StopReason.USER -> {
                        saveCurrentCheckpoint()
                        publishProgress(
                            ScanPhase.PAUSED_USER,
                            getString(R.string.status_paused_by_user),
                            forceNotif = true
                        )
                    }
                    else -> {
                        database.clearCheckpoint()
                        val completedMsg = if (stopReason.get() == StopReason.HIT_TARGET_REACHED) {
                            getString(R.string.status_completed_hit_cap, hitCount.get())
                        } else {
                            getString(R.string.status_completed_summary, hitCount.get(), residentialCount.get())
                        }
                        publishProgress(ScanPhase.COMPLETED, completedMsg, forceNotif = true)

                        // Optional auto-upload after clean completion
                        if (config.autoUploadOnFinish && settings.hasWorkerCredentials()) {
                            isUploadPhase.set(true)
                            runAutoUpload(effectiveRegion, config)
                        }
                    }
                }
            } catch (_: CancellationException) {
                flushCooldownBatch()
                _hitsFlow.value = database.getAllResults(maxTlsMs)
                if (isUploadPhase.get()) {
                    // Scan already completed; do not re-save stale checkpoint or overwrite COMPLETED with PAUSED_USER
                    _progressFlow.value = _progressFlow.value.copy(
                        phase = ScanPhase.COMPLETED,
                        hasCheckpoint = database.hasCheckpoint(),
                        lastUploadSummary = getString(R.string.status_upload_failed, "Cancelled")
                    )
                } else {
                    saveCurrentCheckpoint()
                    val reason = stopReason.get()
                    if (reason == StopReason.LOW_BATTERY) {
                        publishProgress(
                            ScanPhase.PAUSED_LOW_BATTERY,
                            getString(R.string.status_low_battery_paused),
                            forceNotif = true
                        )
                    } else {
                        publishProgress(
                            ScanPhase.PAUSED_USER,
                            getString(R.string.status_paused_by_user),
                            forceNotif = true
                        )
                    }
                }
            } catch (t: Throwable) {
                flushCooldownBatch()
                _hitsFlow.value = database.getAllResults(maxTlsMs)
                if (isUploadPhase.get()) {
                    _progressFlow.value = _progressFlow.value.copy(
                        phase = ScanPhase.COMPLETED,
                        hasCheckpoint = database.hasCheckpoint(),
                        lastUploadSummary = getString(
                            R.string.status_upload_failed,
                            t.message ?: t.javaClass.simpleName
                        )
                    )
                } else {
                    saveCurrentCheckpoint()
                    publishProgress(
                        ScanPhase.ERROR,
                        t.message ?: t.javaClass.simpleName,
                        forceNotif = true
                    )
                }
            } finally {
                unregisterBatteryMonitor()
                releaseWakeLockSafe()
                stopForegroundAndSelf()
            }
        }
    }

    private suspend fun buildInitialWorkList(
        config: ScanConfig,
        regionId: String,
        profile: ScanProfile,
        cooldownIps: Set<String>,
        onStatus: (String) -> Unit
    ): List<CandidateEndpoint> {
        val ports = if (profile == ScanProfile.GENTLE) listOf(443) else config.normalPorts
        val maxIps = profile.maxIps
        val allowCf = config.includeCfOfficial

        val selectedIds = PresetCatalog.parseSelectedRegionIds(regionId)
        if (selectedIds.size == 1 && selectedIds[0] == PresetCatalog.REGION_CUSTOM) {
            val parsed = IpFilter.parseCustomTargets(config.customRawTargets, allowCfOfficial = allowCf)
            val directEndpoints = parsed.endpoints.filter { it.ip !in cooldownIps }
            val allCidrs = LinkedHashSet<String>(parsed.cidrs)

            if (parsed.asns.isNotEmpty()) {
                val asnCidrs = asnClient.getPrefixesForAsns(parsed.asns) { done, total, asn ->
                    onStatus(getString(R.string.status_fetching_asn, done, total, asn))
                }
                allCidrs.addAll(asnCidrs)
            }

            val sampledIps = if (allCidrs.isNotEmpty()) {
                val remainingQuota = (maxIps - directEndpoints.size).coerceAtLeast(0)
                if (remainingQuota > 0) {
                    SubnetSampler.sampleAcross24(
                        cidrStrings = allCidrs.toList(),
                        maxCount = remainingQuota,
                        cooldownIps = cooldownIps,
                        allowCfOfficial = allowCf
                    )
                } else {
                    emptyList()
                }
            } else {
                emptyList()
            }

            val orderedFromCidrs = IpFilter.orderByPortRoundRobin(sampledIps, ports, allowCfOfficial = allowCf)
            val merged = LinkedHashMap<String, CandidateEndpoint>()
            for (ep in directEndpoints) {
                val normalized = if (profile == ScanProfile.GENTLE) ep.copy(port = 443) else ep
                merged.putIfAbsent(normalized.key, normalized)
            }
            for (ep in orderedFromCidrs) {
                merged.putIfAbsent(ep.key, ep)
            }
            return merged.values.take(if (profile == ScanProfile.GENTLE) maxIps else maxIps * ports.size)
        }

        val preset = PresetCatalog.resolveCompositePreset(regionId)
        val isMultiRegion = selectedIds.size > 1
        val slots = ArrayList<List<CandidateEndpoint>>()

        // Slot 0 (Personal Edition only): curated private gold /24 seeds + region-isolated live pool /24s
        if (BuildConfig.IS_PERSONAL_EDITION) {
            val personalCidrs = LinkedHashSet<String>()
            val seedMap = ProbeParser.parsePersonalSeedCidrs(BuildConfig.PERSONAL_SEED_CIDRS)
            val regionKey = selectedIds.first().uppercase()
            var regionPoolMap = settings.loadPoolCidrsByRegion()
            if (regionPoolMap.isEmpty() && settings.hasWorkerCredentials()) {
                val fresh = ingestClient.fetchStatus(settings.getWorkerUrl(), settings.getBearerToken())
                if (fresh.poolCount > 0) {
                    settings.savePoolContextCache(
                        fresh.poolCount,
                        fresh.poolIps,
                        fresh.poolCidrs,
                        fresh.poolCidrsByRegion
                    )
                    regionPoolMap = fresh.poolCidrsByRegion
                    _queueStatusFlow.value = fresh
                }
            }
            if (preset.isGlobalMix) {
                val allBuckets = ArrayList<List<String>>()
                seedMap.values.forEach { allBuckets.add(it.shuffled()) }
                regionPoolMap.values.forEach { allBuckets.add(it.shuffled()) }
                val allLive = settings.loadPoolContextCache().third
                if (allLive.isNotEmpty()) allBuckets.add(allLive.shuffled())
                var bIdx = 0
                var more = true
                while (more) {
                    more = false
                    for (bucket in allBuckets) {
                        if (bIdx < bucket.size) {
                            more = true
                            personalCidrs.add(bucket[bIdx])
                        }
                    }
                    bIdx++
                }
            } else if (isMultiRegion) {
                val perRegionBuckets = ArrayList<List<String>>(selectedIds.size)
                for (id in selectedIds) {
                    val rk = id.uppercase()
                    val combined = LinkedHashSet<String>()
                    seedMap[rk]?.let { combined.addAll(it) }
                    regionPoolMap[rk]?.let { combined.addAll(it) }
                    if (combined.isNotEmpty()) {
                        perRegionBuckets.add(combined.toList().shuffled())
                    }
                }
                var bIdx = 0
                var more = true
                while (more) {
                    more = false
                    for (bucket in perRegionBuckets) {
                        if (bIdx < bucket.size) {
                            more = true
                            personalCidrs.add(bucket[bIdx])
                        }
                    }
                    bIdx++
                }
            } else {
                seedMap[regionKey]?.let { personalCidrs.addAll(it) }
                regionPoolMap[regionKey]?.let { personalCidrs.addAll(it) }
            }
            val personalTarget = (maxIps * 45) / 100
            if (personalCidrs.isNotEmpty() && personalTarget > 0) {
                val personalIps = SubnetSampler.sampleAcross24(
                    cidrStrings = personalCidrs.toList(),
                    maxCount = personalTarget,
                    cooldownIps = cooldownIps,
                    allowCfOfficial = allowCf
                )
                if (personalIps.isNotEmpty()) {
                    slots.add(personalIps.map { CandidateEndpoint(it, 443) })
                }
            }
        }

        // Slot 1: Curated active public feeds
        onStatus(getString(R.string.status_fetching_feeds))
        val feedCandidates = feedClient.getCandidatesForRegion(preset.countryCodes, allowCfOfficial = allowCf)
        val regionalFeeds = if (preset.isGlobalMix || isMultiRegion) {
            val filtered = if (preset.isGlobalMix) {
                feedCandidates
            } else {
                feedCandidates.filter { it.cc in preset.countryCodes }
            }
            PublicFeedClient.interleaveByCountry(filtered.shuffled())
        } else {
            feedCandidates.filter { it.cc in preset.countryCodes }.shuffled()
        }
        val anyFeeds = if (preset.isGlobalMix || isMultiRegion) emptyList() else feedCandidates.filter { it.cc == "ANY" }.shuffled()
        val effectiveFeeds = if (preset.isGlobalMix || isMultiRegion || regionalFeeds.size >= 40) {
            regionalFeeds
        } else {
            regionalFeeds + anyFeeds.take(40 - regionalFeeds.size)
        }

        val feedPct = if (BuildConfig.IS_PERSONAL_EDITION) 15 else 35
        val feedTarget = (maxIps * feedPct) / 100
        val feedSlot = ArrayList<CandidateEndpoint>(feedTarget)
        val feedSeen = HashSet<String>()
        for (fc in effectiveFeeds) {
            if (fc.ip in cooldownIps) continue
            val p = if (profile == ScanProfile.GENTLE) 443 else fc.port
            val ep = CandidateEndpoint(fc.ip, p)
            if (feedSeen.add(ep.key)) {
                feedSlot.add(ep)
                if (feedSlot.size >= feedTarget) break
            }
        }
        if (feedSlot.isNotEmpty()) slots.add(feedSlot)

        // Slot 2: Active /24 neighbor expansion from regional feed hits + curated seed /24s
        val neighborCidrs = LinkedHashSet<String>()
        val neighborFeedLimit = if (preset.isGlobalMix || isMultiRegion) 180 else Int.MAX_VALUE
        for (fc in effectiveFeeds) {
            if ((preset.isGlobalMix || isMultiRegion) && fc.cc == "ANY") continue
            val parts = fc.ip.split('.')
            if (parts.size == 4) {
                neighborCidrs.add("${parts[0]}.${parts[1]}.${parts[2]}.0/24")
                if (neighborCidrs.size >= neighborFeedLimit) break
            }
        }
        neighborCidrs.addAll(preset.seedCidrs)
        val neighborPct = if (BuildConfig.IS_PERSONAL_EDITION) 20 else 35
        val neighborTarget = (maxIps * neighborPct) / 100
        if (neighborCidrs.isNotEmpty() && neighborTarget > 0) {
            val neighborIps = SubnetSampler.sampleAcross24(
                cidrStrings = neighborCidrs.toList(),
                maxCount = neighborTarget,
                cooldownIps = cooldownIps,
                allowCfOfficial = allowCf
            )
            if (neighborIps.isNotEmpty()) {
                slots.add(neighborIps.map { CandidateEndpoint(it, 443) })
            }
        }

        // Slot 3: Boutique high-density IDC/VPS ASNs
        val idcAsns = if (isMultiRegion) {
            preset.idcAsns.take(minOf(selectedIds.size * 2, 8))
        } else {
            preset.idcAsns.shuffled().take(5)
        }
        val idcPct = if (BuildConfig.IS_PERSONAL_EDITION) 15 else 20
        val idcTarget = (maxIps * idcPct) / 100
        if (idcAsns.isNotEmpty() && idcTarget > 0) {
            val idcCidrs = asnClient.getPrefixesForAsns(idcAsns) { done, total, asn ->
                onStatus(getString(R.string.status_fetching_asn, done, total, asn))
            }
            if (idcCidrs.isNotEmpty()) {
                val idcIps = SubnetSampler.sampleAcross24(
                    cidrStrings = idcCidrs,
                    maxCount = idcTarget,
                    cooldownIps = cooldownIps,
                    allowCfOfficial = allowCf
                )
                if (idcIps.isNotEmpty()) {
                    slots.add(idcIps.map { CandidateEndpoint(it, 443) })
                }
            }
        }

        // Slot 4: Residential ISP ASNs exploration (~10%)
        val resAsns = when {
            preset.isGlobalMix -> preset.residentialAsns.shuffled().take(3)
            isMultiRegion -> preset.residentialAsns.take(minOf(selectedIds.size, 4))
            else -> preset.residentialAsns.shuffled().take(2)
        }
        val resTarget = (maxIps * 10) / 100
        if (resAsns.isNotEmpty() && resTarget > 0) {
            val resCidrs = asnClient.getPrefixesForAsns(resAsns) { done, total, asn ->
                onStatus(getString(R.string.status_fetching_asn, done, total, asn))
            }
            if (resCidrs.isNotEmpty()) {
                val resIps = SubnetSampler.sampleAcross24(
                    cidrStrings = resCidrs,
                    maxCount = resTarget,
                    cooldownIps = cooldownIps,
                    allowCfOfficial = allowCf
                )
                if (resIps.isNotEmpty()) {
                    slots.add(resIps.map { CandidateEndpoint(it, 443) })
                }
            }
        }

        // Slot 5 (optional): Official Cloudflare Anycast ranges (local/export only, never uploaded)
        if (allowCf) {
            val cfTarget = (maxIps * 25) / 100
            val cfIps = SubnetSampler.sampleAcross24(
                cidrStrings = IpFilter.CLOUDFLARE_IPV4_CIDR_STRINGS,
                maxCount = cfTarget,
                cooldownIps = cooldownIps,
                allowCfOfficial = true
            )
            if (cfIps.isNotEmpty()) {
                slots.add(cfIps.map { CandidateEndpoint(it, 443) })
            }
        }

        if (slots.isEmpty()) return emptyList()

        // Interleave all slots round-robin so high-hit active nodes & neighbors appear immediately
        val primaryMerged = LinkedHashMap<String, CandidateEndpoint>()
        var idx = 0
        var progressed = true
        while (primaryMerged.size < maxIps && progressed) {
            progressed = false
            for (slot in slots) {
                if (idx < slot.size) {
                    progressed = true
                    val ep = slot[idx]
                    primaryMerged.putIfAbsent(ep.key, ep)
                    if (primaryMerged.size >= maxIps) break
                }
            }
            idx++
        }

        // Primary list only: alternate ports are probed dynamically ONLY for alive hosts (saves ~15k timeouts).
        return primaryMerged.values.toList()
    }

    private suspend fun runAutoUpload(regionId: String, config: ScanConfig) {
        _progressFlow.value = _progressFlow.value.copy(
            phase = ScanPhase.UPLOADING,
            statusDetail = getString(R.string.status_uploading)
        )
        val inPoolIps = if (BuildConfig.IS_PERSONAL_EDITION) {
            settings.loadPoolContextCache().second
        } else {
            emptySet()
        }
        val unuploaded = database.getAllResults(config.maxTlsMs).filter { !it.uploaded }
        val report = ingestClient.uploadHits(
            workerUrl = settings.getWorkerUrl(),
            bearerToken = settings.getBearerToken(),
            hits = unuploaded,
            onlyClean = config.onlyCleanUpload,
            onlyResidential = config.onlyResidentialUpload,
            regionId = regionId,
            maxTlsMs = config.maxTlsMs,
            inPoolIps = inPoolIps,
            maxCleanRisk = config.maxUploadRisk
        )
        if (report.uploadedEndpoints.isNotEmpty()) {
            database.markUploaded(report.uploadedEndpoints)
            _hitsFlow.value = database.getAllResults(config.maxTlsMs)
        }
        val summary = if (report.ok) {
            "${getString(R.string.status_upload_ok, report.submittedCount)} (${report.message})"
        } else {
            getString(R.string.status_upload_failed, report.message)
        }
        _progressFlow.value = _progressFlow.value.copy(
            phase = ScanPhase.COMPLETED,
            lastUploadSummary = summary
        )
        val updatedStatus = ingestClient.fetchStatus(
            settings.getWorkerUrl(),
            settings.getBearerToken()
        )
        if (updatedStatus.poolCount > 0) {
            settings.savePoolContextCache(
                updatedStatus.poolCount,
                updatedStatus.poolIps,
                updatedStatus.poolCidrs,
                updatedStatus.poolCidrsByRegion
            )
        }
        _queueStatusFlow.value = updatedStatus
    }

    private fun requestStopInternal(reason: StopReason) {
        stopReason.compareAndSet(StopReason.NONE, reason)
        scanJob?.cancel()
    }

    private fun triggerLowBatteryPause() {
        if (scanJob?.isActive == true) {
            requestStopInternal(StopReason.LOW_BATTERY)
        }
    }

    private fun isCurrentBatteryTooLowUnplugged(): Boolean {
        val sticky = runCatching {
            registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        }.getOrNull() ?: return false
        return isBatteryTooLowUnplugged(sticky)
    }

    private fun isBatteryTooLowUnplugged(intent: Intent): Boolean {
        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
        val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        val plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0)
        if (level < 0 || scale <= 0) return false
        val pct = (level * 100) / scale
        val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL ||
            plugged != 0
        return !isCharging && pct < LOW_BATTERY_THRESHOLD_PCT
    }

    private fun registerBatteryMonitor() {
        if (!batteryReceiverRegistered.compareAndSet(false, true)) return
        val ok = runCatching {
            val filter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(batteryReceiver, filter, Context.RECEIVER_EXPORTED)
            } else {
                registerReceiver(batteryReceiver, filter)
            }
            true
        }.getOrDefault(false)
        if (!ok) {
            batteryReceiverRegistered.set(false)
        }
    }

    private fun unregisterBatteryMonitor() {
        if (!batteryReceiverRegistered.compareAndSet(true, false)) return
        runCatching { unregisterReceiver(batteryReceiver) }
    }

    private fun acquireWakeLockSafe() {
        runCatching {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return
            if (wakeLock == null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKE_LOCK_TAG).apply {
                    setReferenceCounted(false)
                }
            }
            if (wakeLock?.isHeld == false) {
                wakeLock?.acquire(WAKE_LOCK_TIMEOUT_MS)
            }
        }
    }

    private fun releaseWakeLockSafe() {
        runCatching {
            val wl = wakeLock
            if (wl != null && wl.isHeld) {
                wl.release()
            }
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val existing = nm.getNotificationChannel(CHANNEL_ID)
        if (existing == null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notif_channel_desc)
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this, 0, openIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, ScanForegroundService::class.java).apply {
            action = ACTION_STOP_SCAN
        }
        val stopPending = PendingIntent.getService(
            this, 1, stopIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_radar)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setContentIntent(openPending)
            .addAction(R.drawable.ic_stop, getString(R.string.action_stop), stopPending)
            .build()
    }

    private fun promoteToForeground(text: String) {
        runCatching {
            val notification = buildNotification(text)
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                } else {
                    0
                }
            )
        }
    }

    private fun updateNotification(text: String) {
        runCatching {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            nm.notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    private fun stopForegroundAndSelf() {
        runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    companion object {
        const val ACTION_START_SCAN = "io.github.cfedgescanner.action.START_SCAN"
        const val ACTION_RESUME_SCAN = "io.github.cfedgescanner.action.RESUME_SCAN"
        const val ACTION_STOP_SCAN = "io.github.cfedgescanner.action.STOP_SCAN"

        private const val CHANNEL_ID = "cf_edge_scan_channel"
        private const val NOTIFICATION_ID = 1042
        private const val WAKE_LOCK_TAG = "CFEdgeScanner:ScanWakeLock"
        private const val WAKE_LOCK_TIMEOUT_MS = 45L * 60L * 1000L
        private const val LOW_BATTERY_THRESHOLD_PCT = 20

        @Volatile
        private var activeService: ScanForegroundService? = null

        private val _progressFlow = MutableStateFlow(ScanProgress())
        val progressFlow: StateFlow<ScanProgress> = _progressFlow.asStateFlow()

        private val _hitsFlow = MutableStateFlow<List<HitResult>>(emptyList())
        val hitsFlow: StateFlow<List<HitResult>> = _hitsFlow.asStateFlow()

        private val _queueStatusFlow = MutableStateFlow(QueueStatus())
        val queueStatusFlow: StateFlow<QueueStatus> = _queueStatusFlow.asStateFlow()

        fun startScan(context: Context) {
            val intent = Intent(context, ScanForegroundService::class.java).apply {
                action = ACTION_START_SCAN
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun resumeScan(context: Context) {
            val intent = Intent(context, ScanForegroundService::class.java).apply {
                action = ACTION_RESUME_SCAN
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stopScan() {
            activeService?.requestStopInternal(StopReason.USER)
        }

        suspend fun loadPersistedState(context: Context) = kotlinx.coroutines.withContext(Dispatchers.IO) {
            val db = ScannerDatabase.getInstance(context)
            val settings = SecureSettingsStore.getInstance(context)
            val maxTlsMs = ProbeParser.effectiveMaxTlsMsForRegion(
                settings.getMaxTlsMs(),
                settings.getSelectedRegionId()
            )
            db.pruneExpiredScannedIps()
            val hits = db.getAllResults(maxTlsMs)
            _hitsFlow.value = hits
            val current = _progressFlow.value
            if (!current.isActive) {
                val validHits = hits.count { !it.isSelfExit && !it.cfShieldBlocked }
                val newHits = hits.count { !it.isSelfExit && !it.cfShieldBlocked && it.isNewDiscovery }
                val resHits = hits.count { !it.isSelfExit && !it.cfShieldBlocked && it.isTrueResidential }
                val selfBlocked = hits.count { it.isSelfExit }
                val cfBlocked = hits.count { it.cfShieldBlocked }
                val unknownRisk = hits.count { !it.isSelfExit && !it.cfShieldBlocked && it.fraudScore !in 0..100 }
                _progressFlow.value = current.copy(
                    regionId = settings.getSelectedRegionId(),
                    profile = settings.getScanProfile(),
                    hitCount = validHits,
                    newDiscoveryCount = newHits,
                    residentialCount = resHits,
                    selfExitBlockedCount = selfBlocked,
                    cfShieldBlockedCount = cfBlocked,
                    unknownRiskCount = unknownRisk,
                    maxTlsMs = maxTlsMs,
                    hasCheckpoint = db.hasCheckpoint()
                )
            }
            if (BuildConfig.IS_PERSONAL_EDITION && _queueStatusFlow.value.poolCount == 0) {
                val (pCount, pIps, pCidrs) = settings.loadPoolContextCache()
                val pByRegion = settings.loadPoolCidrsByRegion()
                if (pCount > 0) {
                    _queueStatusFlow.value = _queueStatusFlow.value.copy(
                        poolCount = pCount,
                        poolIps = pIps,
                        poolCidrs = pCidrs,
                        poolCidrsByRegion = pByRegion
                    )
                }
            }
        }

        suspend fun resortPersistedHits(context: Context) = kotlinx.coroutines.withContext(Dispatchers.IO) {
            val settings = SecureSettingsStore.getInstance(context)
            val maxTlsMs = ProbeParser.effectiveMaxTlsMsForRegion(
                settings.getMaxTlsMs(),
                settings.getSelectedRegionId()
            )
            val sorted = ProbeParser.sortHits(_hitsFlow.value, maxTlsMs = maxTlsMs)
            _hitsFlow.value = sorted
            _progressFlow.value = _progressFlow.value.copy(maxTlsMs = maxTlsMs)
        }

        suspend fun clearResults(context: Context) = kotlinx.coroutines.withContext(Dispatchers.IO) {
            val db = ScannerDatabase.getInstance(context)
            db.clearResults()
            db.clearCheckpoint()
            _hitsFlow.value = emptyList()
            val cur = _progressFlow.value
            if (!cur.isActive) {
                _progressFlow.value = cur.copy(
                    phase = ScanPhase.IDLE,
                    scannedCount = 0,
                    totalPlanned = 0,
                    hitCount = 0,
                    newDiscoveryCount = 0,
                    residentialCount = 0,
                    selfExitBlockedCount = 0,
                    cfShieldBlockedCount = 0,
                    slowSkippedCount = 0,
                    regionMismatchSkippedCount = 0,
                    unknownRiskCount = 0,
                    hasCheckpoint = false,
                    batteryPaused = false,
                    statusDetail = ""
                )
            }
        }

        suspend fun refreshQueueStatus(context: Context): QueueStatus =
            kotlinx.coroutines.withContext(Dispatchers.IO) {
                val settings = SecureSettingsStore.getInstance(context)
                val status = IngestClient().fetchStatus(
                    workerUrl = settings.getWorkerUrl(),
                    bearerToken = settings.getBearerToken()
                )
                if (status.poolCount > 0) {
                    settings.savePoolContextCache(
                        status.poolCount,
                        status.poolIps,
                        status.poolCidrs,
                        status.poolCidrsByRegion
                    )
                }
                _queueStatusFlow.value = status
                status
            }

        suspend fun uploadCurrentHits(context: Context): UploadReport =
            kotlinx.coroutines.withContext(Dispatchers.IO) {
                val db = ScannerDatabase.getInstance(context)
                val settings = SecureSettingsStore.getInstance(context)
                val maxTlsMs = ProbeParser.effectiveMaxTlsMsForRegion(
                    settings.getMaxTlsMs(),
                    settings.getSelectedRegionId()
                )
                val hits = db.getAllResults(maxTlsMs)
                val inPoolIps = if (BuildConfig.IS_PERSONAL_EDITION) {
                    settings.loadPoolContextCache().second
                } else {
                    emptySet()
                }
                val report = IngestClient().uploadHits(
                    workerUrl = settings.getWorkerUrl(),
                    bearerToken = settings.getBearerToken(),
                    hits = hits,
                    onlyClean = settings.isOnlyCleanUpload(),
                    onlyResidential = settings.isOnlyResidentialUpload(),
                    regionId = settings.getSelectedRegionId(),
                    maxTlsMs = maxTlsMs,
                    inPoolIps = inPoolIps,
                    maxCleanRisk = settings.getMaxUploadRisk()
                )
                if (report.uploadedEndpoints.isNotEmpty()) {
                    db.markUploaded(report.uploadedEndpoints)
                    _hitsFlow.value = db.getAllResults(maxTlsMs)
                }
                if (report.ok) {
                    val refreshed = IngestClient().fetchStatus(
                        settings.getWorkerUrl(),
                        settings.getBearerToken()
                    )
                    if (refreshed.poolCount > 0) {
                        settings.savePoolContextCache(
                            refreshed.poolCount,
                            refreshed.poolIps,
                            refreshed.poolCidrs,
                            refreshed.poolCidrsByRegion
                        )
                    }
                    _queueStatusFlow.value = refreshed
                }
                report
            }
    }
}
