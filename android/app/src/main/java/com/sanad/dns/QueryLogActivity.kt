package com.sanad.dns

import android.os.Bundle
import android.view.Menu
import android.view.MenuItem
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class QueryLogActivity : AppCompatActivity() {
    
    private lateinit var binding: com.sanad.dns.databinding.ActivityQueryLogBinding
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = com.sanad.dns.databinding.ActivityQueryLogBinding.inflate(layoutInflater)
        setContentView(binding.root)
        
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = getString(R.string.query_log)
        
        setupUI()
        loadQueryLog()
    }
    
    private fun setupUI() {
        binding.rvQueryLog.layoutManager = LinearLayoutManager(this)
        // binding.rvQueryLog.adapter = QueryLogAdapter(...)
        
        binding.btnRefresh.setOnClickListener {
            loadQueryLog()
        }
        
        binding.btnExportCsv.setOnClickListener {
            exportCsv()
        }
    }
    
    private fun loadQueryLog() {
        lifecycleScope.launch {
            val entries = withContext(Dispatchers.IO) {
                SanadManager.getInstance(this@QueryLogActivity).queryLog(limit = 100)
            }
            // Update adapter with entries
        }
    }
    
    private fun exportCsv() {
        lifecycleScope.launch {
            val csv = withContext(Dispatchers.IO) {
                SanadManager.getInstance(this@QueryLogActivity).exportQueryLogCsv(1000)
            }
            // Save/share CSV
            Toast.makeText(this@QueryLogActivity, "CSV exported - TODO", Toast.LENGTH_SHORT).show()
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
            R.id.action_filter -> {
                // Show filter dialog
                Toast.makeText(this@QueryLogActivity, "Filter - TODO", Toast.LENGTH_SHORT).show()
                true
            }
            R.id.action_clear -> {
                // Clear log
                Toast.makeText(this@QueryLogActivity, "Clear log - TODO", Toast.LENGTH_SHORT).show()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }
}