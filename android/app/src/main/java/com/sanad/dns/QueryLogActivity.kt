package com.sanad.dns

import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Query log screen.
 *
 * Real path: rows come from `SanadCore.queryLog` -> `QueryLogger::query`, which
 * reads the JSON-line files written next to the configured `queryLog.path`.
 * Filters are passed as null (not "") and the JSON is parsed with the real
 * snake_case field names in [SanadJson]; before this change the log was always
 * empty for three separate reasons (empty-string filters, rotated filename
 * mismatch in the Rust storage reader, camelCase DTO fields).
 *
 * When there is nothing to show the screen says *why* (logging disabled in
 * settings, or no query seen yet) instead of rendering a blank list.
 */
class QueryLogActivity : AppCompatActivity() {

    private lateinit var binding: com.sanad.dns.databinding.ActivityQueryLogBinding
    private val adapter = QueryLogAdapter()

    private val createCsv = registerForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri ->
        if (uri == null) {
            Toast.makeText(this, getString(R.string.csv_export_cancelled), Toast.LENGTH_SHORT).show()
        } else {
            writeCsv(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = com.sanad.dns.databinding.ActivityQueryLogBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = getString(R.string.query_log)

        binding.rvQueryLog.layoutManager = LinearLayoutManager(this)
        binding.rvQueryLog.adapter = adapter

        binding.btnRefresh.setOnClickListener { loadQueryLog() }
        binding.btnExportCsv.setOnClickListener { startCsvExport() }

        loadQueryLog()
    }

    private fun loadQueryLog() {
        lifecycleScope.launch {
            val manager = SanadManager.getInstance(this@QueryLogActivity)
            val entries = withContext(Dispatchers.IO) {
                if (!manager.isRunning()) emptyList() else manager.queryLog(limit = 100)
            }
            adapter.submit(entries)

            val loggingEnabled = AppConfig.loadSettings(this@QueryLogActivity).queryLogEnabled
            binding.tvEmpty.visibility = if (entries.isEmpty()) View.VISIBLE else View.GONE
            binding.tvEmpty.text = when {
                !manager.isRunning() -> getString(R.string.query_log_engine_off)
                !loggingEnabled -> getString(R.string.query_log_disabled)
                else -> getString(R.string.query_log_empty)
            }
        }
    }

    private fun startCsvExport() {
        val manager = SanadManager.getInstance(this)
        if (!manager.isRunning()) {
            Toast.makeText(this, getString(R.string.query_log_engine_off), Toast.LENGTH_LONG).show()
            return
        }
        createCsv.launch("sanad-query-log.csv")
    }

    private fun writeCsv(uri: android.net.Uri) {
        lifecycleScope.launch {
            val csv = withContext(Dispatchers.IO) {
                SanadManager.getInstance(this@QueryLogActivity).exportQueryLogCsv(1000)
            }
            if (csv.isNullOrBlank()) {
                Toast.makeText(this@QueryLogActivity, getString(R.string.csv_export_failed), Toast.LENGTH_LONG).show()
                return@launch
            }
            val written = withContext(Dispatchers.IO) {
                try {
                    contentResolver.openOutputStream(uri)?.use { it.write(csv.toByteArray()) }
                    true
                } catch (e: Exception) {
                    false
                }
            }
            Toast.makeText(
                this@QueryLogActivity,
                getString(if (written) R.string.csv_export_done else R.string.csv_export_failed),
                Toast.LENGTH_LONG
            ).show()
        }
    }

    override fun onCreateOptionsMenu(menu: Menu?): Boolean {
        menuInflater.inflate(R.menu.menu_query_log, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            android.R.id.home -> {
                finish()
                true
            }
            R.id.action_refresh -> {
                loadQueryLog()
                true
            }
            R.id.action_export_csv -> {
                startCsvExport()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }
}
