package com.sanad.dns

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Log
import android.view.Menu
import android.view.MenuItem
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.snackbar.Snackbar
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    private val TAG = "MainActivity"
    private var sanadManager: SanadManager? = null
    private var isRunning = false
    private lateinit var binding: com.sanad.dns.databinding.ActivityMainBinding

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            SanadVpnService.startVpn(this)
            Snackbar.make(binding.root, "Starting DNS-only VPN", Snackbar.LENGTH_SHORT).show()
        } else {
            Snackbar.make(
                binding.root,
                getString(R.string.error_vpn_permission),
                Snackbar.LENGTH_LONG
            ).show()
        }
        updateEngineUI()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try {
            binding = com.sanad.dns.databinding.ActivityMainBinding.inflate(layoutInflater)
            setContentView(binding.root)

            setSupportActionBar(binding.toolbar)

            sanadManager = SanadManager.getInstance(this)

            setupUI()
            observeEngineState()
            refreshStats()
            updateEngineUI()
        } catch (e: Throwable) {
            Log.e(TAG, "onCreate failed", e)
            throw e
        }
    }

    private fun setupUI() {
        binding.btnStartStop.setOnClickListener {
            if (isRunning) {
                stopEngine()
            } else {
                startEngine()
            }
        }

        binding.btnVpn.setOnClickListener {
            toggleVpn()
        }

        binding.btnFilterLists.setOnClickListener {
            safeStartActivity(FilterListsActivity::class.java)
        }

        binding.btnCustomRules.setOnClickListener {
            safeStartActivity(CustomRulesActivity::class.java)
        }

        binding.btnQueryLog.setOnClickListener {
            safeStartActivity(QueryLogActivity::class.java)
        }

        binding.btnDnsSettings.setOnClickListener {
            safeStartActivity(DnsSettingsActivity::class.java)
        }

        binding.btnParentalControl.setOnClickListener {
            safeStartActivity(ParentalControlActivity::class.java)
        }

        binding.btnSettings.setOnClickListener {
            safeStartActivity(SettingsActivity::class.java)
        }

        binding.fabRefresh.setOnClickListener {
            refreshStats()
        }
    }

    private fun safeStartActivity(cls: Class<*>) {
        try {
            startActivity(Intent(this, cls))
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to start ${cls.simpleName}", e)
            Snackbar.make(binding.root, "Error: ${e.message}", Snackbar.LENGTH_LONG).show()
        }
    }

    private fun observeEngineState() {
        lifecycleScope.launch {
            sanadManager?.addStatsListener(object : SanadManager.OnStatsListener {
                override fun onStatsUpdate(stats: SanadManager.EngineStats) {
                    runOnUiThread { updateStatsUI(stats) }
                }

                override fun onCacheStatsUpdate(stats: SanadManager.CacheStats) {
                    runOnUiThread { updateCacheStatsUI(stats) }
                }
            })
        }
    }

    private fun startEngine() {
        lifecycleScope.launch {
            val success = try {
                sanadManager?.start() ?: false
            } catch (e: Throwable) {
                Log.e(TAG, "startEngine failed", e)
                false
            }
            runOnUiThread {
                isRunning = success
                updateEngineUI()
                if (success) {
                    Snackbar.make(binding.root, "SANAD-DNS started", Snackbar.LENGTH_SHORT).show()
                } else {
                    Snackbar.make(binding.root, "Failed to start — check config", Snackbar.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun stopEngine() {
        lifecycleScope.launch {
            try {
                sanadManager?.stop()
            } catch (e: Throwable) {
                Log.e(TAG, "stopEngine failed", e)
            }
            runOnUiThread {
                isRunning = false
                updateEngineUI()
                Snackbar.make(binding.root, "SANAD-DNS stopped", Snackbar.LENGTH_SHORT).show()
            }
        }
    }

    private fun toggleVpn() {
        try {
            if (SanadVpnService.isVpnActive(this)) {
                SanadVpnService.stopVpn(this)
                Snackbar.make(binding.root, "VPN stopped", Snackbar.LENGTH_SHORT).show()
            } else {
                val consent = VpnService.prepare(this)
                if (consent != null) {
                    vpnPermissionLauncher.launch(consent)
                } else {
                    SanadVpnService.startVpn(this)
                }
            }
        } catch (e: Throwable) {
            Log.e(TAG, "toggleVpn failed", e)
            Snackbar.make(binding.root, "VPN error: ${e.message}", Snackbar.LENGTH_LONG).show()
        }
        updateEngineUI()
    }

    private fun updateEngineUI() {
        try {
            if (isRunning) {
                binding.statusChip.text = getString(R.string.status_running)
                binding.statusChip.chipBackgroundColor = android.content.res.ColorStateList.valueOf(
                    getColor(R.color.status_running)
                )
                binding.statusChip.setTextColor(getColor(R.color.on_success))
                binding.btnStartStop.text = getString(R.string.stop)
                binding.btnStartStop.setIconResource(R.drawable.ic_stop)
            } else {
                binding.statusChip.text = getString(R.string.status_stopped)
                binding.statusChip.chipBackgroundColor = android.content.res.ColorStateList.valueOf(
                    getColor(R.color.status_stopped)
                )
                binding.statusChip.setTextColor(getColor(R.color.on_error))
                binding.btnStartStop.text = getString(R.string.start)
                binding.btnStartStop.setIconResource(R.drawable.ic_play)
            }

            val vpnActive = SanadVpnService.isVpnActive(this)
            binding.btnVpn.text = if (vpnActive) "Stop VPN" else "Start VPN"
            binding.btnVpn.setIconResource(if (vpnActive) R.drawable.ic_vpn_off else R.drawable.ic_vpn)
        } catch (e: Throwable) {
            Log.e(TAG, "updateEngineUI failed", e)
        }
    }

    private fun updateStatsUI(stats: SanadManager.EngineStats) {
        try {
            binding.tvTotalQueries.text = formatNumber(stats.totalQueries)
            binding.tvBlocked.text = formatNumber(stats.blocked)
            binding.tvAllowed.text = formatNumber(stats.allowed)
        } catch (e: Throwable) {
            Log.e(TAG, "updateStatsUI failed", e)
        }
    }

    private fun updateCacheStatsUI(stats: SanadManager.CacheStats) {
        try {
            binding.tvCacheHitRate.text = String.format("%.1f%%", stats.hitRate * 100)
        } catch (e: Throwable) {
            Log.e(TAG, "updateCacheStatsUI failed", e)
        }
    }

    private fun refreshStats() {
        lifecycleScope.launch {
            try {
                val stats = withContext(Dispatchers.IO) { sanadManager?.getStats() }
                stats?.let { updateStatsUI(it) }

                val cacheStats = withContext(Dispatchers.IO) { sanadManager?.getCacheStats() }
                cacheStats?.let { updateCacheStatsUI(it) }
            } catch (e: Throwable) {
                Log.e(TAG, "refreshStats failed", e)
            }
        }
    }

    private fun formatNumber(num: Long): String {
        return when {
            num >= 1_000_000 -> String.format("%.1fM", num / 1_000_000.0)
            num >= 1_000 -> String.format("%.1fK", num / 1_000.0)
            else -> num.toString()
        }
    }

    override fun onCreateOptionsMenu(menu: Menu?): Boolean {
        menuInflater.inflate(R.menu.menu_main, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.action_about -> {
                safeStartActivity(AboutActivity::class.java)
                true
            }
            R.id.action_export_config -> {
                exportConfig()
                true
            }
            R.id.action_import_config -> {
                importConfig()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    private fun exportConfig() {
        Snackbar.make(binding.root, "Export config - TODO", Snackbar.LENGTH_SHORT).show()
    }

    private fun importConfig() {
        Snackbar.make(binding.root, "Import config - TODO", Snackbar.LENGTH_SHORT).show()
    }

    override fun onResume() {
        super.onResume()
        refreshStats()
        updateEngineUI()
    }
}
