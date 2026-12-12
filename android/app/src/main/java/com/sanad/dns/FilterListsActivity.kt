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

class FilterListsActivity : AppCompatActivity() {
    
    private lateinit var binding: com.sanad.dns.databinding.ActivityFilterListsBinding
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = com.sanad.dns.databinding.ActivityFilterListsBinding.inflate(layoutInflater)
        setContentView(binding.root)
        
        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = getString(R.string.filter_lists)
        
        setupUI()
        loadFilterLists()
    }
    
    private fun setupUI() {
        binding.btnAddFilterList.setOnClickListener {
            showAddFilterListDialog()
        }
        
        binding.rvFilterLists.layoutManager = LinearLayoutManager(this)
        // binding.rvFilterLists.adapter = FilterListAdapter(...)
    }
    
    private fun loadFilterLists() {
        lifecycleScope.launch {
            val lists = withContext(Dispatchers.IO) {
                SanadManager.getInstance(this@FilterListsActivity).getFilterLists()
            }
            // Update adapter with lists
        }
    }
    
    private fun showAddFilterListDialog() {
        // TODO: Show dialog to add filter list
        Toast.makeText(this@FilterListsActivity, "Add filter list - TODO", Toast.LENGTH_SHORT).show()
    }
    
    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }
}