package io.github.cfedgescanner.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import io.github.cfedgescanner.BuildConfig
import io.github.cfedgescanner.R
import io.github.cfedgescanner.core.IpFilter
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.core.UploadFilterResult
import io.github.cfedgescanner.data.SecureSettingsStore
import io.github.cfedgescanner.databinding.ActivityMainBinding
import io.github.cfedgescanner.databinding.DialogCustomTargetsBinding
import io.github.cfedgescanner.model.HitResult
import io.github.cfedgescanner.model.PresetCatalog
import io.github.cfedgescanner.model.QueueStatus
import io.github.cfedgescanner.model.ScanPhase
import io.github.cfedgescanner.model.ScanProfile
import io.github.cfedgescanner.model.ScanProgress
import io.github.cfedgescanner.service.ScanForegroundService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Main screen: region preset selection, profile toggle, single primary scan action,
 * real-time progress metrics, Worker queue sync, and sorted node results list.
 * 主界面：地区芯片选择、双档位切换、单一主操作按钮、实时指标与节点结果流。
 */
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var settings: SecureSettingsStore
    private lateinit var adapter: HitResultAdapter

    private var pendingStartResume: Boolean? = null
    private var pendingCustomInputField: com.google.android.material.textfield.TextInputEditText? = null
    private var pendingExportLines: List<String> = emptyList()
    private var suppressUiCallbacks = false

    private val notificationPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        // Proceed with foreground service regardless of permission grant (graceful degradation)
        val resume = pendingStartResume
        pendingStartResume = null
        if (resume != null) {
            launchScanService(resume)
        }
    }

    private val openTargetFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            importTargetsFromUri(uri)
        }
    }

    private val createExportFileLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { uri: Uri? ->
        if (uri != null) {
            writeExportFile(uri, pendingExportLines)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        applySystemBarInsets()

        settings = SecureSettingsStore.getInstance(this)
        setupTopBar()
        setupRegionAndProfileControls()
        setupActionControls()
        setupSyncControls()
        setupResultsList()
        observeServiceFlows()

        lifecycleScope.launch {
            ScanForegroundService.loadPersistedState(this@MainActivity)
            if (settings.hasWorkerCredentials()) {
                ScanForegroundService.refreshQueueStatus(this@MainActivity)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        suppressUiCallbacks = true
        binding.switchOnlyClean.isChecked = settings.isOnlyCleanUpload()
        binding.switchOnlyClean.text = getString(R.string.switch_only_clean, settings.getMaxUploadRisk())
        binding.switchOnlyResidential.isChecked = settings.isOnlyResidentialUpload()
        binding.switchAutoUpload.isChecked = settings.isAutoUploadOnFinish()
        suppressUiCallbacks = false
        val maxTlsMs = currentEffectiveMaxTlsMs()
        if (::adapter.isInitialized) {
            adapter.maxTlsMs = maxTlsMs
        }
        lifecycleScope.launch {
            ScanForegroundService.resortPersistedHits(this@MainActivity)
            updateFilterSummary(ScanForegroundService.hitsFlow.value)
        }
        if (settings.hasWorkerCredentials()) {
            lifecycleScope.launch {
                ScanForegroundService.refreshQueueStatus(this@MainActivity)
            }
        } else {
            renderQueueStatus(QueueStatus(configured = false))
        }
    }

    private fun applySystemBarInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.rootContainer) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
    }

    private fun setupTopBar() {
        val editionLabel = if (BuildConfig.IS_PERSONAL_EDITION) {
            getString(R.string.edition_personal)
        } else {
            getString(R.string.edition_oss)
        }
        binding.tvEditionBadge.text = "$editionLabel · v${BuildConfig.VERSION_NAME}"
        binding.btnSettings.setOnClickListener {
            startActivity(Intent(this, SettingsActivity::class.java))
        }
    }

    private fun setupRegionAndProfileControls() {
        suppressUiCallbacks = true
        val savedRegion = settings.getSelectedRegionId()
        binding.chipGroupRegion.check(regionIdToChipId(savedRegion))
        updateCustomSummaryVisibility(savedRegion == PresetCatalog.REGION_CUSTOM)

        val savedProfile = settings.getScanProfile()
        binding.toggleProfile.check(
            if (savedProfile == ScanProfile.NORMAL) R.id.btnProfileNormal else R.id.btnProfileGentle
        )
        updateProfileDescription(savedProfile)
        suppressUiCallbacks = false

        binding.chipGroupRegion.setOnCheckedStateChangeListener { _, checkedIds ->
            if (suppressUiCallbacks) return@setOnCheckedStateChangeListener
            val chipId = checkedIds.firstOrNull() ?: return@setOnCheckedStateChangeListener
            val regionId = chipIdToRegionId(chipId)
            settings.setSelectedRegionId(regionId)
            val effMaxTls = currentEffectiveMaxTlsMs()
            if (::adapter.isInitialized) {
                adapter.maxTlsMs = effMaxTls
            }
            updateFilterSummary(ScanForegroundService.hitsFlow.value)
            val isCustom = (regionId == PresetCatalog.REGION_CUSTOM)
            updateCustomSummaryVisibility(isCustom)
            if (isCustom && settings.getCustomRawTargets().isBlank()) {
                showCustomTargetsDialog()
            }
        }

        binding.btnEditCustom.setOnClickListener {
            showCustomTargetsDialog()
        }

        binding.toggleProfile.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (suppressUiCallbacks || !isChecked) return@addOnButtonCheckedListener
            val profile = if (checkedId == R.id.btnProfileNormal) {
                ScanProfile.NORMAL
            } else {
                ScanProfile.GENTLE
            }
            settings.setScanProfile(profile)
            updateProfileDescription(profile)
        }
    }

    private fun setupActionControls() {
        binding.btnPrimaryAction.setOnClickListener {
            val active = ScanForegroundService.progressFlow.value.isActive
            if (active) {
                ScanForegroundService.stopScan()
            } else {
                requestPermissionsAndStart(resume = false)
            }
        }

        binding.btnResume.setOnClickListener {
            requestPermissionsAndStart(resume = true)
        }

        binding.btnClear.setOnClickListener {
            if (ScanForegroundService.progressFlow.value.isActive) return@setOnClickListener
            lifecycleScope.launch {
                ScanForegroundService.clearResults(this@MainActivity)
                showSnack(getString(R.string.toast_cleared))
            }
        }
    }

    private fun setupSyncControls() {
        suppressUiCallbacks = true
        binding.switchOnlyClean.isChecked = settings.isOnlyCleanUpload()
        binding.switchOnlyClean.text = getString(R.string.switch_only_clean, settings.getMaxUploadRisk())
        binding.switchOnlyResidential.isChecked = settings.isOnlyResidentialUpload()
        binding.switchAutoUpload.isChecked = settings.isAutoUploadOnFinish()
        suppressUiCallbacks = false

        binding.switchOnlyClean.setOnCheckedChangeListener { _, isChecked ->
            if (!suppressUiCallbacks) {
                settings.setOnlyCleanUpload(isChecked)
                updateFilterSummary(ScanForegroundService.hitsFlow.value)
            }
        }
        binding.switchOnlyResidential.setOnCheckedChangeListener { _, isChecked ->
            if (!suppressUiCallbacks) {
                settings.setOnlyResidentialUpload(isChecked)
                updateFilterSummary(ScanForegroundService.hitsFlow.value)
            }
        }
        binding.switchAutoUpload.setOnCheckedChangeListener { _, isChecked ->
            if (!suppressUiCallbacks) settings.setAutoUploadOnFinish(isChecked)
        }

        binding.btnRefreshQueue.setOnClickListener {
            lifecycleScope.launch {
                ScanForegroundService.refreshQueueStatus(this@MainActivity)
            }
        }

        binding.btnUpload.setOnClickListener {
            if (!settings.hasWorkerCredentials()) {
                showSnack(getString(R.string.toast_upload_unconfigured))
                return@setOnClickListener
            }
            binding.btnUpload.isEnabled = false
            lifecycleScope.launch {
                val report = ScanForegroundService.uploadCurrentHits(this@MainActivity)
                binding.btnUpload.isEnabled = true
                val msg = when {
                    !report.ok -> getString(R.string.toast_upload_err, report.message)
                    report.submittedCount == 0 -> {
                        val stats = report.filterStats
                        if (stats != null && stats.totalSkipped > 0) {
                            getString(R.string.toast_upload_empty_detail, formatSkipReasons(stats))
                        } else {
                            getString(R.string.toast_upload_empty)
                        }
                    }
                    else -> "${getString(R.string.toast_upload_done, report.submittedCount, report.batchesSent)} · ${report.message}"
                }
                showSnack(msg)
            }
        }

        binding.btnCopyExport.setOnClickListener {
            showExportOptionsDialog()
        }
    }

    private fun setupResultsList() {
        adapter = HitResultAdapter { hit ->
            val line = ProbeParser.formatExtraTxtLine(hit)
            copyToClipboard(line)
            showSnack(getString(R.string.toast_copied_count, 1))
        }
        adapter.maxTlsMs = currentEffectiveMaxTlsMs()
        binding.rvResults.layoutManager = LinearLayoutManager(this)
        binding.rvResults.adapter = adapter
        binding.rvResults.itemAnimator = null
    }

    private fun observeServiceFlows() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    ScanForegroundService.progressFlow.collect { progress ->
                        renderProgress(progress)
                    }
                }
                launch {
                    ScanForegroundService.hitsFlow.collect { hits ->
                        renderHits(hits)
                    }
                }
                launch {
                    ScanForegroundService.queueStatusFlow.collect { status ->
                        renderQueueStatus(status)
                    }
                }
            }
        }
    }

    private fun renderProgress(progress: ScanProgress) {
        val active = progress.isActive

        // Primary button toggles between single accent blue Start and restrained red Stop
        if (active) {
            binding.btnPrimaryAction.setText(R.string.action_stop)
            binding.btnPrimaryAction.setIconResource(R.drawable.ic_stop)
            binding.btnPrimaryAction.backgroundTintList =
                ColorStateList.valueOf(ContextCompat.getColor(this, R.color.accent_danger))
        } else {
            binding.btnPrimaryAction.setText(R.string.action_start_scan)
            binding.btnPrimaryAction.setIconResource(R.drawable.ic_play)
            binding.btnPrimaryAction.backgroundTintList =
                ColorStateList.valueOf(ContextCompat.getColor(this, R.color.accent_primary))
        }

        binding.btnResume.visibility = if (!active && progress.hasCheckpoint) View.VISIBLE else View.GONE
        binding.btnClear.isEnabled = !active
        binding.chipGroupRegion.isEnabled = !active
        for (i in 0 until binding.chipGroupRegion.childCount) {
            binding.chipGroupRegion.getChildAt(i).isEnabled = !active
        }
        binding.btnProfileGentle.isEnabled = !active
        binding.btnProfileNormal.isEnabled = !active

        if (progress.phase == ScanPhase.PREPARING || progress.phase == ScanPhase.UPLOADING) {
            binding.progressScan.isIndeterminate = true
        } else {
            binding.progressScan.isIndeterminate = false
            val pct = if (progress.totalPlanned > 0) {
                ((progress.scannedCount.toLong() * 100L) / progress.totalPlanned.toLong())
                    .toInt()
                    .coerceIn(0, 100)
            } else {
                0
            }
            binding.progressScan.progress = pct
        }

        val statusText = buildString {
            append(progress.statusDetail.ifBlank { getString(R.string.status_idle) })
            if (progress.newDiscoveryCount > 0) {
                append(" · ").append(
                    getString(R.string.status_new_discovery_suffix, progress.newDiscoveryCount)
                )
            }
            if (progress.cfShieldBlockedCount > 0) {
                append(" · ").append(
                    getString(R.string.status_cf_shield_suffix, progress.cfShieldBlockedCount)
                )
            }
            if (progress.slowSkippedCount > 0) {
                append(" · ").append(
                    getString(R.string.status_slow_skipped_suffix, progress.slowSkippedCount, progress.maxTlsMs)
                )
            }
            if (progress.regionMismatchSkippedCount > 0) {
                append(" · ").append(
                    getString(R.string.status_region_mismatch_suffix, progress.regionMismatchSkippedCount)
                )
            }
            if (progress.unknownRiskCount > 0) {
                append(" · ").append(
                    getString(R.string.status_unknown_risk_suffix, progress.unknownRiskCount)
                )
            }
            if (progress.lastUploadSummary.isNotBlank() && progress.phase == ScanPhase.COMPLETED) {
                append(" · ").append(progress.lastUploadSummary)
            }
        }
        binding.tvStatusDetail.text = statusText

        binding.tvMetricScanned.text = getString(
            R.string.progress_ratio_format,
            progress.scannedCount,
            progress.totalPlanned
        )
        binding.tvMetricRate.text = getString(R.string.rate_format, progress.ratePerSec)
        binding.tvMetricHits.text = progress.hitCount.toString()
        binding.tvMetricResidential.text = progress.residentialCount.toString()

        if (progress.selfPublicIp.isNotBlank()) {
            binding.tvSelfIpInfo.visibility = View.VISIBLE
            binding.tvSelfIpInfo.text = getString(
                R.string.self_ip_banner_format,
                progress.selfPublicIp,
                progress.selfExitBlockedCount
            )
        } else {
            binding.tvSelfIpInfo.visibility = View.GONE
        }

        updateEmptyStateMessage(ScanForegroundService.hitsFlow.value, progress)
    }

    private fun renderHits(hits: List<HitResult>) {
        adapter.maxTlsMs = currentEffectiveMaxTlsMs()
        adapter.inPoolIps = currentInPoolIps()
        binding.tvResultsHeader.text = getString(R.string.section_results, hits.size)
        updateEmptyStateMessage(hits, ScanForegroundService.progressFlow.value)
        updateFilterSummary(hits)
        adapter.submitList(hits)
    }

    private fun currentEffectiveMaxTlsMs(): Int =
        ProbeParser.effectiveMaxTlsMsForRegion(
            settings.getMaxTlsMs(),
            settings.getSelectedRegionId()
        )

    private fun currentInPoolIps(): Set<String> {
        if (!BuildConfig.IS_PERSONAL_EDITION) return emptySet()
        val live = ScanForegroundService.queueStatusFlow.value.poolIps
        return if (live.isNotEmpty()) live else settings.loadPoolContextCache().second
    }

    private fun updateEmptyStateMessage(hits: List<HitResult>, progress: ScanProgress) {
        if (hits.isNotEmpty()) {
            binding.tvEmptyResults.visibility = View.GONE
            return
        }
        binding.tvEmptyResults.visibility = View.VISIBLE
        binding.tvEmptyResults.text = when {
            progress.slowSkippedCount > 0 ->
                getString(R.string.results_empty_slow_hint, progress.slowSkippedCount, progress.maxTlsMs)
            progress.selfExitBlockedCount > 0 ->
                getString(R.string.results_empty_self_hint, progress.selfExitBlockedCount)
            else -> getString(R.string.results_empty)
        }
    }

    private fun updateFilterSummary(hits: List<HitResult>) {
        if (hits.isEmpty()) {
            binding.tvFilterSummary.visibility = View.GONE
            return
        }
        val stats = ProbeParser.filterHitsWithStats(
            hits = hits,
            onlyClean = settings.isOnlyCleanUpload(),
            onlyResidential = settings.isOnlyResidentialUpload(),
            maxTlsMs = currentEffectiveMaxTlsMs(),
            inPoolIps = currentInPoolIps(),
            maxCleanRisk = settings.getMaxUploadRisk()
        )
        binding.tvFilterSummary.visibility = View.VISIBLE
        binding.tvFilterSummary.text = when {
            stats.totalSkipped > 0 && stats.ipv6EligibleCount > 0 ->
                getString(
                    R.string.filter_summary_with_ipv6_skipped,
                    stats.eligible.size,
                    stats.ipv6EligibleCount,
                    formatSkipReasons(stats)
                )
            stats.totalSkipped > 0 ->
                getString(R.string.filter_summary_format, stats.eligible.size, formatSkipReasons(stats))
            stats.ipv6EligibleCount > 0 ->
                getString(R.string.filter_summary_with_ipv6, stats.eligible.size, stats.ipv6EligibleCount)
            else ->
                getString(R.string.filter_summary_all_ready, stats.eligible.size)
        }
    }

    private fun formatSkipReasons(stats: UploadFilterResult): String {
        val reasons = ArrayList<String>(9)
        if (stats.skippedCfShield > 0) reasons.add(getString(R.string.filter_reason_cf_shield, stats.skippedCfShield))
        if (stats.skippedInPool > 0) reasons.add(getString(R.string.filter_reason_in_pool, stats.skippedInPool))
        if (stats.skippedUnknownRisk > 0) reasons.add(getString(R.string.filter_reason_unknown_risk, stats.skippedUnknownRisk))
        if (stats.skippedHighRisk > 0) {
            reasons.add(getString(R.string.filter_reason_high_risk, stats.skippedHighRisk, settings.getMaxUploadRisk()))
        }
        if (stats.skippedSlow > 0) reasons.add(getString(R.string.filter_reason_slow, stats.skippedSlow))
        if (stats.skippedNonResidential > 0) reasons.add(getString(R.string.filter_reason_non_res, stats.skippedNonResidential))
        if (stats.skippedCfOfficial > 0) reasons.add(getString(R.string.filter_reason_cf, stats.skippedCfOfficial))
        if (stats.skippedSelfExit > 0) reasons.add(getString(R.string.filter_reason_self, stats.skippedSelfExit))
        if (stats.skippedPort80 > 0) reasons.add(getString(R.string.filter_reason_port80, stats.skippedPort80))
        return if (reasons.isNotEmpty()) reasons.joinToString(", ") else getString(R.string.filter_reason_none)
    }

    private fun renderQueueStatus(status: QueueStatus) {
        if (::adapter.isInitialized) {
            adapter.inPoolIps = currentInPoolIps()
        }
        binding.tvQueueStatus.text = when {
            !status.configured -> getString(R.string.queue_unconfigured)
            status.reachable && status.poolCount > 0 -> {
                val last = status.lastConsumedAt.ifBlank { getString(R.string.queue_never_consumed) }
                getString(R.string.queue_status_online_with_pool, status.poolCount, status.pendingCount, last)
            }
            status.reachable -> {
                val last = status.lastConsumedAt.ifBlank { getString(R.string.queue_never_consumed) }
                getString(R.string.queue_status_online, status.pendingCount, last)
            }
            else -> getString(R.string.queue_status_error, status.lastError.ifBlank { "Error" })
        }
        updateFilterSummary(ScanForegroundService.hitsFlow.value)
    }

    private fun requestPermissionsAndStart(resume: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this, Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                pendingStartResume = resume
                notificationPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        launchScanService(resume)
    }

    private fun launchScanService(resume: Boolean) {
        if (resume) {
            ScanForegroundService.resumeScan(this)
        } else {
            ScanForegroundService.startScan(this)
        }
    }

    private fun updateProfileDescription(profile: ScanProfile) {
        binding.tvProfileDesc.setText(
            if (profile == ScanProfile.NORMAL) {
                R.string.profile_normal_desc
            } else {
                R.string.profile_gentle_desc
            }
        )
    }

    private fun updateCustomSummaryVisibility(visible: Boolean) {
        binding.rowCustomSummary.visibility = if (visible) View.VISIBLE else View.GONE
        if (!visible) return
        val raw = settings.getCustomRawTargets()
        if (raw.isBlank()) {
            binding.tvCustomSummary.setText(R.string.custom_targets_empty_hint)
        } else {
            val parsed = IpFilter.parseCustomTargets(raw)
            binding.tvCustomSummary.text = getString(
                R.string.custom_targets_summary,
                parsed.asns.size,
                parsed.cidrs.size,
                parsed.endpoints.size
            )
        }
    }

    private fun showCustomTargetsDialog() {
        val dialogBinding = DialogCustomTargetsBinding.inflate(LayoutInflater.from(this))
        dialogBinding.etCustomTargets.setText(settings.getCustomRawTargets())
        pendingCustomInputField = dialogBinding.etCustomTargets

        dialogBinding.btnPickTargetFile.setOnClickListener {
            openTargetFileLauncher.launch(arrayOf("text/plain", "text/csv", "text/*", "application/octet-stream"))
        }

        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.dialog_custom_title)
            .setView(dialogBinding.root)
            .setPositiveButton(R.string.action_save) { _, _ ->
                val text = dialogBinding.etCustomTargets.text?.toString().orEmpty()
                settings.setCustomRawTargets(text)
                updateCustomSummaryVisibility(true)
            }
            .setNegativeButton(R.string.action_cancel, null)
            .setOnDismissListener { pendingCustomInputField = null }
            .show()
    }

    private fun importTargetsFromUri(uri: Uri) {
        lifecycleScope.launch {
            val content = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                }.getOrNull()
            }
            if (content != null) {
                val lineCount = content.lineSequence().count { it.isNotBlank() }
                pendingCustomInputField?.setText(content)
                settings.setCustomRawTargets(content)
                updateCustomSummaryVisibility(settings.getSelectedRegionId() == PresetCatalog.REGION_CUSTOM)
                showSnack(getString(R.string.toast_imported_file, lineCount))
            }
        }
    }

    private fun showExportOptionsDialog() {
        val maxTlsMs = currentEffectiveMaxTlsMs()
        val filterResult = ProbeParser.filterHitsWithStats(
            hits = ScanForegroundService.hitsFlow.value,
            onlyClean = settings.isOnlyCleanUpload(),
            onlyResidential = settings.isOnlyResidentialUpload(),
            maxTlsMs = maxTlsMs,
            inPoolIps = currentInPoolIps(),
            maxCleanRisk = settings.getMaxUploadRisk()
        )
        val eligible = filterResult.eligible
        if (eligible.isEmpty()) {
            val msg = if (filterResult.totalSkipped > 0) {
                getString(R.string.toast_no_exportable_detail, formatSkipReasons(filterResult))
            } else {
                getString(R.string.toast_no_exportable)
            }
            showSnack(msg)
            return
        }

        val options = arrayOf(
            getString(R.string.export_opt_extra_txt),
            getString(R.string.export_opt_detailed),
            getString(R.string.export_opt_save_file)
        )
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.export_dialog_title)
            .setItems(options) { _, which ->
                when (which) {
                    0 -> {
                        val lines = eligible.map { ProbeParser.formatExtraTxtLine(it) }
                        copyToClipboard(lines.joinToString("\n"))
                        showSnack(getString(R.string.toast_copied_count, lines.size))
                    }
                    1 -> {
                        val lines = eligible.map { ProbeParser.formatDetailedLine(it, maxTlsMs = maxTlsMs) }
                        copyToClipboard(lines.joinToString("\n"))
                        showSnack(getString(R.string.toast_copied_count, lines.size))
                    }
                    2 -> {
                        pendingExportLines = eligible.map { ProbeParser.formatExtraTxtLine(it) }
                        createExportFileLauncher.launch("extra.txt")
                    }
                }
            }
            .show()
    }

    private fun writeExportFile(uri: Uri, lines: List<String>) {
        lifecycleScope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openOutputStream(uri)?.bufferedWriter(Charsets.UTF_8)?.use { w ->
                        w.write(lines.joinToString("\n"))
                        w.write("\n")
                    }
                    true
                }.getOrDefault(false)
            }
            if (ok) {
                showSnack(getString(R.string.toast_exported_count, lines.size))
            }
        }
    }

    private fun copyToClipboard(text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText("CFEdgeScanner", text))
    }

    private fun showSnack(message: String) {
        Snackbar.make(binding.root, message, Snackbar.LENGTH_SHORT).show()
    }

    private fun regionIdToChipId(regionId: String): Int = when (regionId.uppercase()) {
        PresetCatalog.REGION_SG -> R.id.chipSg
        PresetCatalog.REGION_HK -> R.id.chipHk
        PresetCatalog.REGION_JP -> R.id.chipJp
        PresetCatalog.REGION_US -> R.id.chipUs
        PresetCatalog.REGION_KR -> R.id.chipKr
        PresetCatalog.REGION_TW -> R.id.chipTw
        PresetCatalog.REGION_PH -> R.id.chipPh
        PresetCatalog.REGION_TR -> R.id.chipTr
        PresetCatalog.REGION_EU -> R.id.chipEu
        PresetCatalog.REGION_GLOBAL -> R.id.chipGlobal
        PresetCatalog.REGION_CUSTOM -> R.id.chipCustom
        else -> R.id.chipSg
    }

    private fun chipIdToRegionId(chipId: Int): String = when (chipId) {
        R.id.chipSg -> PresetCatalog.REGION_SG
        R.id.chipHk -> PresetCatalog.REGION_HK
        R.id.chipJp -> PresetCatalog.REGION_JP
        R.id.chipUs -> PresetCatalog.REGION_US
        R.id.chipKr -> PresetCatalog.REGION_KR
        R.id.chipTw -> PresetCatalog.REGION_TW
        R.id.chipPh -> PresetCatalog.REGION_PH
        R.id.chipTr -> PresetCatalog.REGION_TR
        R.id.chipEu -> PresetCatalog.REGION_EU
        R.id.chipGlobal -> PresetCatalog.REGION_GLOBAL
        R.id.chipCustom -> PresetCatalog.REGION_CUSTOM
        else -> PresetCatalog.REGION_SG
    }
}
