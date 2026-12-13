package com.sanad.dns

import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.sanad.dns.databinding.ItemQueryLogBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class QueryLogActivity : AppCompatActivity() {

    private lateinit var binding: com.sanad.dns.databinding.ActivityQueryLogBinding
    private val entries = mutableListOf<SanadManager.QueryLogEntry>()
    private val adapter = LogAdapter()
    private var domainFilter: String = ""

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

        loadQueryLog()
    }

    private fun manager(): SanadManager = SanadManager.getInstance(this)

    private fun loadQueryLog() {
        lifecycleScope.launch {
            val loaded = try {
                withContext(Dispatchers.IO) {
                    manager().queryLog(
                        limit = 100,
                        domain = domainFilter.ifBlank { null }
                    )
                }
            } catch (error: Throwable) {
                emptyList()
            }
            entries.clear()
            entries.addAll(loaded)
            adapter.notifyDataSetChanged()
            if (entries.isEmpty()) {
                Toast.makeText(this@QueryLogActivity, R.string.no_query_log, Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun exportCsv() {
        lifecycleScope.launch {
            val csv = try {
                withContext(Dispatchers.IO) { manager().exportQueryLogCsv(1000) }
            } catch (error: Throwable) {
                null
            }
            if (csv.isNullOrBlank()) {
                Toast.makeText(this@QueryLogActivity, R.string.export_empty, Toast.LENGTH_SHORT).show()
                return@launch
            }
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/csv"
                putExtra(Intent.EXTRA_SUBJECT, "SANAD-DNS query log")
                putExtra(Intent.EXTRA_TEXT, csv)
            }
            startActivity(Intent.createChooser(share, getString(R.string.export)))
        }
    }

    private fun showFilterDialog() {
        val input = EditText(this).apply {
            hint = getString(R.string.filter_domain_hint)
            inputType = InputType.TYPE_CLASS_TEXT
            setText(domainFilter)
            setSelection(text.length)
        }
        val container = FrameLayout(this).apply {
            val padding = (16 * resources.displayMetrics.density).toInt()
            setPadding(padding, 0, padding, 0)
            addView(input)
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.filter)
            .setView(container)
            .setNegativeButton(android.R.string.cancel, null)
            .setNeutralButton(R.string.clear) { _, _ ->
                domainFilter = ""
                loadQueryLog()
            }
            .setPositiveButton(android.R.string.ok) { _, _ ->
                domainFilter = input.text.toString().trim()
                loadQueryLog()
            }
            .show()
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
            R.id.action_filter -> {
                showFilterDialog()
                true
            }
            R.id.action_export_csv -> {
                exportCsv()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    private inner class LogAdapter : RecyclerView.Adapter<LogAdapter.Holder>() {

        inner class Holder(val item: ItemQueryLogBinding) :
            RecyclerView.ViewHolder(item.root)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
            val item = ItemQueryLogBinding.inflate(
                LayoutInflater.from(parent.context),
                parent,
                false
            )
            return Holder(item)
        }

        override fun getItemCount(): Int = entries.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val entry = entries[position]
            holder.item.tvDomain.text = entry.domain
            holder.item.tvQtype.text = entry.queryType
            holder.item.tvClientIp.text = entry.clientIp
            holder.item.tvProtocol.text = entry.protocol.uppercase()
            holder.item.tvProtocol.visibility =
                if (entry.protocol.isBlank()) View.GONE else View.VISIBLE
            holder.item.tvTime.text = timeOf(entry.timestamp)
            holder.item.tvLatency.text = "${entry.latencyMs} ms"
            holder.item.tvResult.text = when {
                entry.blocked -> "Blocked"
                entry.cached -> "Cached"
                entry.responseCode.isNotBlank() -> "rcode ${entry.responseCode}"
                else -> "Allowed"
            }
            holder.item.ivStatus.alpha = if (entry.blocked) 0.5f else 1.0f
        }

        private fun timeOf(timestamp: String): String {
            if (timestamp.isBlank()) return ""
            val time = timestamp.substringAfter('T', timestamp)
            return time.take(8)
        }
    }
}
