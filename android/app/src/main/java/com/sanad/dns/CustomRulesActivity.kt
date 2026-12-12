package com.sanad.dns

import android.os.Bundle
import android.view.MenuItem
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class CustomRulesActivity : AppCompatActivity() {
    
    private lateinit var binding: com.sanad.dns.databinding.ActivityCustomRulesBinding
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = com.sanad.dns.databinding.ActivityCustomRulesBinding.inflate(layoutInflater)
        setContentView(binding.root)
        
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = getString(R.string.custom_rules)
        
        setupUI()
        loadCustomRules()
    }
    
    private fun setupUI() {
        binding.btnAddRule.setOnClickListener {
            showAddRuleDialog()
        }
        
        binding.rvCustomRules.layoutManager = LinearLayoutManager(this)
        // binding.rvCustomRules.adapter = CustomRuleAdapter(...)
    }
    
    private fun loadCustomRules() {
        lifecycleScope.launch {
            val rules = withContext(Dispatchers.IO) {
                SanadManager.getInstance(this@CustomRulesActivity).getCustomRules()
            }
            // Update adapter with rules
        }
    }
    
    private fun showAddRuleDialog() {
        // TODO: Show dialog to add custom rule
        Toast.makeText(this@CustomRulesActivity, "Add custom rule - TODO", Toast.LENGTH_SHORT).show()
    }
    
    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }
}