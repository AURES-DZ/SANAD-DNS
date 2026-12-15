package com.sanad.dns

import android.os.Bundle
import android.view.MenuItem
import android.view.View
import androidx.appcompat.app.AppCompatActivity

/**
 * Filter lists screen — explicitly **not implemented** in this build.
 *
 * Why: `SanadDnsEngine::new` only indexes `filtering.customRules`
 * (`crates/dns-engine/src/engine.rs`); `filtering.filterLists` is parsed from
 * config and then ignored, and there is no list downloader/updater in the crate
 * graph reachable from JNI. The former screen offered an "add list" button that
 * only showed a TODO toast, and the JNI `getFilterLists`/`updateFilterList`
 * calls returned `[]`/`true` regardless — a fake success. This screen now says
 * so and points to custom rules instead.
 */
class FilterListsActivity : AppCompatActivity() {

    private lateinit var binding: com.sanad.dns.databinding.ActivityFilterListsBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = com.sanad.dns.databinding.ActivityFilterListsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = getString(R.string.filter_lists)

        // No adapter, no rows: nothing in this build can populate them.
        binding.rvFilterLists.visibility = View.GONE
        binding.btnAddFilterList.visibility = View.GONE
        binding.tvEmpty.visibility = View.VISIBLE
        binding.tvEmpty.text = SanadManager.getInstance(this).filterListsUnsupportedReason
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }
}
