package com.sanad.dns

import android.os.Bundle
import android.view.LayoutInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.sanad.dns.databinding.ItemFilterListBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class FilterListsActivity : AppCompatActivity() {

    private lateinit var binding: com.sanad.dns.databinding.ActivityFilterListsBinding
    private val lists = mutableListOf<SanadManager.FilterList>()
    private val adapter = ListAdapter()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = com.sanad.dns.databinding.ActivityFilterListsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = getString(R.string.filter_lists)
        supportActionBar?.subtitle = getString(R.string.filter_lists_hint)

        // Lists are defined in sanad.yaml. v1.0.1 can re-download them but does
        // not add new lists from the UI, so do not show an add button.
        binding.btnAddFilterList.visibility = View.GONE

        binding.rvFilterLists.layoutManager = LinearLayoutManager(this)
        binding.rvFilterLists.adapter = adapter

        loadFilterLists()
    }

    private fun manager(): SanadManager = SanadManager.getInstance(this)

    private fun loadFilterLists() {
        lifecycleScope.launch {
            val loaded = try {
                withContext(Dispatchers.IO) { manager().getFilterLists() }
            } catch (error: Throwable) {
                emptyList<SanadManager.FilterList>()
            }
            lists.clear()
            lists.addAll(loaded)
            adapter.notifyDataSetChanged()
            if (lists.isEmpty()) {
                Toast.makeText(
                    this@FilterListsActivity,
                    R.string.no_filter_lists,
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun confirmUpdate(list: SanadManager.FilterList) {
        AlertDialog.Builder(this)
            .setTitle(R.string.update)
            .setMessage(list.name)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.update) { _, _ -> updateList(list.name) }
            .show()
    }

    private fun updateList(name: String) {
        lifecycleScope.launch {
            val updated = try {
                withContext(Dispatchers.IO) { manager().updateFilterList(name) }
            } catch (error: Throwable) {
                false
            }
            Toast.makeText(
                this@FilterListsActivity,
                if (updated) {
                    getString(R.string.list_updated, name)
                } else {
                    getString(R.string.list_update_failed, name)
                },
                Toast.LENGTH_LONG
            ).show()
            if (updated) loadFilterLists()
        }
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    private inner class ListAdapter : RecyclerView.Adapter<ListAdapter.Holder>() {

        inner class Holder(val item: ItemFilterListBinding) :
            RecyclerView.ViewHolder(item.root)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
            val item = ItemFilterListBinding.inflate(
                LayoutInflater.from(parent.context),
                parent,
                false
            )
            return Holder(item)
        }

        override fun getItemCount(): Int = lists.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val list = lists[position]
            holder.item.tvListName.text = list.name
            holder.item.tvListUrl.text = list.url ?: list.path.orEmpty()
            holder.item.tvListFormat.text = list.format.uppercase()
            holder.item.tvListRules.text = if (list.enabled) "Enabled" else "Disabled"
            holder.item.tvListUpdated.visibility = View.GONE
            // The switch only mirrors the YAML value; changing it needs a config
            // editor that does not exist yet.
            holder.item.switchEnabled.isChecked = list.enabled
            holder.item.switchEnabled.isEnabled = false
            holder.item.root.setOnClickListener {
                val index = holder.bindingAdapterPosition
                if (index != RecyclerView.NO_POSITION) {
                    confirmUpdate(lists[index])
                }
            }
        }
    }
}
