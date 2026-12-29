package io.github.cfedgescanner.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import io.github.cfedgescanner.BuildConfig
import io.github.cfedgescanner.R
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.data.ScannerDatabase
import io.github.cfedgescanner.data.SecureSettingsStore
import io.github.cfedgescanner.databinding.ActivitySettingsBinding
import io.github.cfedgescanner.databinding.DialogImportJsonBinding
import io.github.cfedgescanner.model.ProbeMode
import io.github.cfedgescanner.net.IngestClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Settings screen: TLS probe configuration, Normal profile multi-port selection,
 * encrypted Worker credentials + one-click JSON import, connectivity test,
 * live language switcher, and cooldown cache maintenance.
 * 设置页：探针配置、正常档多端口选择、Worker 加密凭据与一键 JSON 导入、连通测试与即时双语切换。
 */
class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding
    private lateinit var settings: SecureSettingsStore
    private lateinit var database: ScannerDatabase
    private var suppressLanguageCallback = false
    private var suppressThemeCallback = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        ViewCompat.setOnApplyWindowInsetsListener(binding.settingsRoot) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        settings = SecureSettingsStore.getInstance(this)
        database = ScannerDatabase.getInstance(this)

        bindInitialValues()
        bindListeners()
        refreshCooldownCount()
    }

    private fun bindInitialValues() {
        val mode = settings.getProbeMode()
        binding.toggleProbeMode.check(
            if (mode == ProbeMode.CUSTOM_HTTP) R.id.btnModeCustom else R.id.btnModeTrace
        )
        updateCustomHttpVisibility(mode)

        binding.etSniHost.setText(settings.getSniHost())
        binding.etProbePath.setText(settings.getProbePath())
        binding.etExpectStatus.setText(settings.getExpectStatus().toString())
        binding.etExpectHeader.setText(settings.getExpectHeader())
        binding.etMaxTlsMs.setText(settings.getMaxTlsMs().toString())
        binding.etMaxUploadRisk.setText(settings.getMaxUploadRisk().toString())
        binding.switchWsProbe.isChecked = settings.isWsProbeEnabled()
        binding.switchCfShield.isChecked = settings.isCfShieldEnabled()
        binding.switchStrictRegion.isChecked = settings.isStrictRegionMatch()
        binding.switchIncludeCfOfficial.isChecked = settings.isIncludeCfOfficial()

        val ports = settings.getNormalPorts().toSet()
        binding.chipPort443.isChecked = true
        binding.chipPort8443.isChecked = 8443 in ports
        binding.chipPort2053.isChecked = 2053 in ports
        binding.chipPort2083.isChecked = 2083 in ports

        if (!settings.secureStorageAvailable) {
            binding.tvKeystoreWarning.visibility = View.VISIBLE
            binding.tvKeystoreWarning.text = getString(
                R.string.worker_keystore_warn,
                settings.secureStorageError ?: "KeyStore error"
            )
        } else {
            binding.tvKeystoreWarning.visibility = View.GONE
        }

        binding.etWorkerUrl.setText(settings.getWorkerUrl())
        binding.etBearerToken.setText(settings.getBearerToken())
        binding.etProxyCheckKey.setText(settings.getProxyCheckApiKey())

        suppressThemeCallback = true
        when (settings.getThemeMode()) {
            SecureSettingsStore.THEME_LIGHT -> binding.toggleTheme.check(R.id.btnThemeLight)
            SecureSettingsStore.THEME_DARK -> binding.toggleTheme.check(R.id.btnThemeDark)
            else -> binding.toggleTheme.check(R.id.btnThemeSystem)
        }
        suppressThemeCallback = false

        suppressLanguageCallback = true
        when (settings.getLanguageTag()) {
            SecureSettingsStore.LANG_EN -> binding.toggleLanguage.check(R.id.btnLangEn)
            SecureSettingsStore.LANG_ZH_CN -> binding.toggleLanguage.check(R.id.btnLangZh)
            else -> binding.toggleLanguage.check(R.id.btnLangSystem)
        }
        suppressLanguageCallback = false

        binding.tvVersionCompliance.text = buildString {
            append("${BuildConfig.APPLICATION_ID} · v${BuildConfig.VERSION_NAME}\n")
            append(getString(R.string.compliance_notice))
        }
    }

    private fun bindListeners() {
        binding.btnBack.setOnClickListener { finish() }

        binding.toggleProbeMode.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val mode = if (checkedId == R.id.btnModeCustom) ProbeMode.CUSTOM_HTTP else ProbeMode.GENERIC_TRACE
            updateCustomHttpVisibility(mode)
        }

        binding.btnSaveSettings.setOnClickListener {
            saveAllSettings()
        }

        binding.btnImportJson.setOnClickListener {
            showImportJsonDialog()
        }

        binding.btnTestWorker.setOnClickListener {
            testWorkerConnection()
        }

        binding.toggleTheme.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (suppressThemeCallback || !isChecked) return@addOnButtonCheckedListener
            val mode = when (checkedId) {
                R.id.btnThemeLight -> SecureSettingsStore.THEME_LIGHT
                R.id.btnThemeDark -> SecureSettingsStore.THEME_DARK
                else -> SecureSettingsStore.THEME_SYSTEM
            }
            settings.setThemeMode(mode)
            settings.applySavedThemeMode()
        }

        binding.toggleLanguage.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (suppressLanguageCallback || !isChecked) return@addOnButtonCheckedListener
            val tag = when (checkedId) {
                R.id.btnLangEn -> SecureSettingsStore.LANG_EN
                R.id.btnLangZh -> SecureSettingsStore.LANG_ZH_CN
                else -> SecureSettingsStore.LANG_SYSTEM
            }
            settings.setLanguageTag(tag)
            applyAppLocale(tag)
        }

        binding.btnClearCooldown.setOnClickListener {
            lifecycleScope.launch {
                withContext(Dispatchers.IO) { database.clearCooldownCache() }
                refreshCooldownCount()
                showSnack(getString(R.string.toast_cooldown_cleared))
            }
        }
    }

    private fun updateCustomHttpVisibility(mode: ProbeMode) {
        binding.groupCustomHttpFields.visibility =
            if (mode == ProbeMode.CUSTOM_HTTP) View.VISIBLE else View.GONE
    }

    private fun saveAllSettings() {
        val sniHost = binding.etSniHost.text?.toString()?.trim().orEmpty()
        val rawPath = binding.etProbePath.text?.toString()?.trim().orEmpty()
        val normalizedPath = if (rawPath.isEmpty()) "/cdn-cgi/trace" else if (rawPath.startsWith("/")) rawPath else "/$rawPath"
        val workerUrl = binding.etWorkerUrl.text?.toString()?.trim().orEmpty()
        val token = binding.etBearerToken.text?.toString()?.trim().orEmpty()
        val proxyCheckKey = binding.etProxyCheckKey.text?.toString()?.trim().orEmpty()

        if (sniHost.isNotEmpty() && !ProbeParser.isSafeSniHost(sniHost)) {
            showSnack(getString(R.string.toast_invalid_input))
            return
        }
        if (!ProbeParser.isSafeProbePath(normalizedPath)) {
            showSnack(getString(R.string.toast_invalid_input))
            return
        }
        if (workerUrl.isNotEmpty() && !ProbeParser.isSafeWorkerUrl(workerUrl)) {
            showSnack(getString(R.string.toast_invalid_input))
            return
        }
        if (token.isNotEmpty() && !ProbeParser.isSafeBearerToken(token)) {
            showSnack(getString(R.string.toast_invalid_input))
            return
        }
        if (proxyCheckKey.isNotEmpty() && !ProbeParser.isSafeBearerToken(proxyCheckKey)) {
            showSnack(getString(R.string.toast_invalid_input))
            return
        }

        val mode = if (binding.toggleProbeMode.checkedButtonId == R.id.btnModeCustom) {
            ProbeMode.CUSTOM_HTTP
        } else {
            ProbeMode.GENERIC_TRACE
        }
        settings.setProbeMode(mode)
        settings.setSniHost(sniHost)
        settings.setProbePath(normalizedPath)
        val status = binding.etExpectStatus.text?.toString()?.trim()?.toIntOrNull() ?: 200
        settings.setExpectStatus(status)
        settings.setExpectHeader(binding.etExpectHeader.text?.toString().orEmpty())
        val rawMaxTls = binding.etMaxTlsMs.text?.toString()?.trim()?.toIntOrNull()
        val normalizedMaxTls = ProbeParser.normalizeMaxTlsMs(rawMaxTls)
        settings.setMaxTlsMs(normalizedMaxTls)
        binding.etMaxTlsMs.setText(normalizedMaxTls.toString())
        val rawMaxRisk = binding.etMaxUploadRisk.text?.toString()?.trim()?.toIntOrNull()
        val normalizedMaxRisk = ProbeParser.normalizeMaxUploadRisk(rawMaxRisk)
        settings.setMaxUploadRisk(normalizedMaxRisk)
        binding.etMaxUploadRisk.setText(normalizedMaxRisk.toString())
        settings.setWsProbeEnabled(binding.switchWsProbe.isChecked)
        settings.setCfShieldEnabled(binding.switchCfShield.isChecked)
        settings.setStrictRegionMatch(binding.switchStrictRegion.isChecked)
        settings.setIncludeCfOfficial(binding.switchIncludeCfOfficial.isChecked)

        val selectedPorts = ArrayList<Int>(4).apply {
            add(443)
            if (binding.chipPort8443.isChecked) add(8443)
            if (binding.chipPort2053.isChecked) add(2053)
            if (binding.chipPort2083.isChecked) add(2083)
        }
        settings.setNormalPorts(selectedPorts)

        val urlOk = if (workerUrl != settings.getWorkerUrl() || workerUrl.isNotEmpty()) {
            settings.setWorkerUrl(workerUrl)
        } else {
            true
        }
        val tokenOk = if (token != settings.getBearerToken() || token.isNotEmpty()) {
            settings.setBearerToken(token)
        } else {
            true
        }

        val pcOk = if (proxyCheckKey != settings.getProxyCheckApiKey() || proxyCheckKey.isNotEmpty()) {
            settings.setProxyCheckApiKey(proxyCheckKey)
        } else {
            true
        }

        if (!urlOk || !tokenOk || !pcOk) {
            showSnack(getString(R.string.toast_keystore_save_failed))
        } else {
            showSnack(getString(R.string.toast_settings_saved))
        }
    }

    private fun showImportJsonDialog() {
        val dialogBinding = DialogImportJsonBinding.inflate(LayoutInflater.from(this))
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.dialog_import_json_title)
            .setView(dialogBinding.root)
            .setPositiveButton(R.string.action_save) { _, _ ->
                val raw = dialogBinding.etImportJson.text?.toString().orEmpty()
                val parsed = SecureSettingsStore.parseImportConfigJson(raw)
                if (parsed == null) {
                    showSnack(getString(R.string.toast_json_invalid))
                    return@setPositiveButton
                }
                val credSaved = settings.applyImportConfig(parsed)
                parsed.workerUrl?.let { binding.etWorkerUrl.setText(it) }
                parsed.token?.let { binding.etBearerToken.setText(it) }
                parsed.proxyCheckKey?.let { binding.etProxyCheckKey.setText(it) }
                parsed.sniHost?.let { binding.etSniHost.setText(it) }
                parsed.probePath?.let { binding.etProbePath.setText(it) }
                parsed.expectStatus?.let { binding.etExpectStatus.setText(it.toString()) }
                parsed.expectHeader?.let { binding.etExpectHeader.setText(it) }
                parsed.includeCfOfficial?.let { binding.switchIncludeCfOfficial.isChecked = it }
                parsed.maxTlsMs?.let { binding.etMaxTlsMs.setText(it.toString()) }
                parsed.maxUploadRisk?.let { binding.etMaxUploadRisk.setText(it.toString()) }
                parsed.strictRegionMatch?.let { binding.switchStrictRegion.isChecked = it }

                if (!credSaved) {
                    showSnack(getString(R.string.toast_keystore_save_failed))
                } else {
                    showSnack(getString(R.string.toast_json_imported))
                }
            }
            .setNegativeButton(R.string.action_cancel, null)
            .show()
    }

    private fun testWorkerConnection() {
        val url = binding.etWorkerUrl.text?.toString()?.trim().orEmpty()
        val token = binding.etBearerToken.text?.toString()?.trim().orEmpty()
        binding.btnTestWorker.isEnabled = false
        lifecycleScope.launch {
            val status = IngestClient().fetchStatus(url, token)
            binding.btnTestWorker.isEnabled = true
            val msg = if (status.reachable) {
                getString(R.string.toast_worker_ok, status.pendingCount)
            } else {
                getString(R.string.toast_worker_fail, status.lastError.ifBlank { "Unconfigured" })
            }
            showSnack(msg)
        }
    }

    private fun applyAppLocale(tag: String) {
        val locales = if (tag == SecureSettingsStore.LANG_SYSTEM) {
            LocaleListCompat.getEmptyLocaleList()
        } else {
            LocaleListCompat.forLanguageTags(tag)
        }
        AppCompatDelegate.setApplicationLocales(locales)
    }

    private fun refreshCooldownCount() {
        lifecycleScope.launch {
            val count = withContext(Dispatchers.IO) { database.getCooldownIpCount() }
            binding.btnClearCooldown.text = getString(R.string.action_clear_cooldown, count)
        }
    }

    private fun showSnack(msg: String) {
        Snackbar.make(binding.root, msg, Snackbar.LENGTH_SHORT).show()
    }
}
