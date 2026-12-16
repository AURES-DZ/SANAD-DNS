package com.sanad.dns

import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.view.Menu
import android.view.MenuItem
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.snackbar.Snackbar
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Single-screen home with **one** honest state.
 *
 * The primary action starts/stops protection (the VPN service, which owns the
 * engine). There is no second, competing "start engine" button anymore: the
 * former `btn_start_stop` started the engine on its own while `btn_vpn` started
 * the VPN, which produced contradictory states. `btn_vpn` is hidden and the
 * remaining button reports the real VPN state.
 *
 * Numbers shown here come from the engine (`SanadManager.getStats`, snake_case
 * mapped in [SanadJson]) and from the VPN packet loop
 * (`SanadVpnService.respondedPacketCount` / `droppedPacketCount`). When the
 * engine or VPN is not up, the bar says so instead of showing success.
 */
class MainActivity : AppCompatActivity() {

    private val TAG = "MainActivity"
    private lateinit var binding: com.sanad.dns.databinding.ActivityMainBinding
    private var manager: SanadManager? = null

    private val statsListener = object : SanadManager.OnStatsListener {
        override fun onStatsUpdate(stats: EngineStats) {
            runOnUiThread { updateStatsUI(stats) }
        }

        override fun onCacheStatsUpdate(stats: CacheStats) {
            runOnUiThread { updateCacheStatsUI(stats) }
        }
    }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                try {
                    SanadVpnService.startVpn(this)
                } catch (e: Throwable) {
                    Log.e(TAG, "Failed to start VPN after consent", e)
                    snack(getString(R.string.vpn_error, e.message ?: e.javaClass.simpleName))
                }
            } else {
                snack(getString(R.string.vpn_permission_required))
            }
            binding.root.postDelayed({ refreshState() }, 500L)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = com.sanad.dns.databinding.ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        setSupportActionBar(binding.toolbar)

        manager = SanadManager.getInstance(this)
        manager?.addStatsListener(statsListener)

        setupUI()
        refreshState()
        refreshStats()
    }

    private fun setupUI() {
        // One primary action: start/stop protection (VPN + engine).
        binding.btnStartStop.setOnClickListener { toggleProtection() }

        // The old second button would start the VPN in parallel with the
        // engine button; it is removed from the flow instead of duplicating it.
        binding.btnVpn.visibility = View.GONE

        binding.btnFilterLists.setOnClickListener { safeStartActivity(FilterListsActivity::class.java) }
        binding.btnCustomRules.setOnClickListener { safeStartActivity(CustomRulesActivity::class.java) }
        binding.btnQueryLog.setOnClickListener { safeStartActivity(QueryLogActivity::class.java) }
        binding.btnDnsSettings.setOnClickListener { safeStartActivity(DnsSettingsActivity::class.java) }
        binding.btnParentalControl.setOnClickListener { safeStartActivity(ParentalControlActivity::class.java) }
        binding.btnSettings.setOnClickListener { safeStartActivity(SettingsActivity::class.java) }

        binding.fabRefresh.setOnClickListener {
            refreshState()
            refreshStats()
        }
    }

    private fun safeStartActivity(cls: Class<*>) {
        try {
            startActivity(Intent(this, cls))
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to start ${cls.simpleName}", e)
            snack("Error: ${e.message}")
        }
    }

    private fun toggleProtection() {
        try {
            if (SanadVpnService.isVpnActive(this)) {
                SanadVpnService.stopVpn(this)
                snack(getString(R.string.protection_stopping))
            } else {
                val consent = SanadVpnService.prepareIntent(this)
                if (consent != null) {
                    vpnPermissionLauncher.launch(consent)
                } else {
                    SanadVpnService.startVpn(this)
                }
            }
        } catch (e: Throwable) {
            Log.e(TAG, "toggleProtection failed", e)
            snack(getString(R.string.vpn_error, e.message ?: e.javaClass.simpleName))
        }
        binding.root.postDelayed({ refreshState() }, 500L)
    }

    /** Renders the one true state: VPN up or not, plus the packet counters. */
    private fun refreshState() {
        val vpnActive = SanadVpnService.isVpnActive(this)
        val engineRunning = manager?.isRunning() == true

        binding.statusChip.text = getString(
            if (vpnActive) R.string.status_running else R.string.status_stopped
        )
        binding.statusChip.chipBackgroundColor = android.content.res.ColorStateList.valueOf(
            getColor(if (vpnActive) R.color.status_running else R.color.status_stopped)
        )
        binding.statusChip.setTextColor(
            getColor(if (vpnActive) R.color.on_success else R.color.on_error)
        )

        binding.btnStartStop.text = getString(
            if (vpnActive) R.string.stop_protection else R.string.start_protection
        )
        binding.btnStartStop.setIconResource(if (vpnActive) R.drawable.ic_stop else R.drawable.ic_play)

        val responded = SanadVpnService.respondedPacketCount()
        val dropped = SanadVpnService.droppedPacketCount()
        val lastError = SanadVpnService.lastPacketError()

        val detail = StringBuilder()
        detail.append(getString(R.string.vpn_counters, responded, dropped))
        detail.append('\n')
        when {
            vpnActive && engineRunning ->
                detail.append(getString(R.string.engine_running, manager?.configPath() ?: ""))
            vpnActive ->
                detail.append(getString(R.string.engine_state_unknown))
            else ->
                detail.append(getString(R.string.protection_off_detail))
        }
        if (!lastError.isNullOrBlank()) {
            detail.append('\n')
            detail.append(getString(R.string.vpn_last_error, lastError))
        }
        binding.tvVpnStatus.text = detail.toString()
    }

    private fun updateStatsUI(stats: EngineStats) {
        try {
            binding.tvTotalQueries.text = formatNumber(stats.totalQueries)
            binding.tvBlocked.text = formatNumber(stats.blocked)
            binding.tvAllowed.text = formatNumber(stats.allowed)
        } catch (e: Throwable) {
            Log.e(TAG, "updateStatsUI failed", e)
        }
    }

    private fun updateCacheStatsUI(stats: CacheStats) {
        try {
            binding.tvCacheHitRate.text = String.format("%.1f%%", stats.hitRate * 100)
        } catch (e: Throwable) {
            Log.e(TAG, "updateCacheStatsUI failed", e)
        }
    }

    private fun refreshStats() {
        lifecycleScope.launch {
            try {
                val stats = withContext(Dispatchers.IO) { manager?.getStats() }
                stats?.let { updateStatsUI(it) }
                val cacheStats = withContext(Dispatchers.IO) { manager?.getCacheStats() }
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

    private fun snack(message: String) {
        Snackbar.make(binding.root, message, Snackbar.LENGTH_LONG).show()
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
            else -> super.onOptionsItemSelected(item)
        }
    }

    override fun onResume() {
        super.onResume()
        refreshState()
        refreshStats()
    }

    override fun onDestroy() {
        super.onDestroy()
        manager?.removeStatsListener(statsListener)
    }
}
