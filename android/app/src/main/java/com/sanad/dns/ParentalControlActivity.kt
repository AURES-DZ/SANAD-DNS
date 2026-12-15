package com.sanad.dns

import android.os.Bundle
import android.view.MenuItem
import androidx.appcompat.app.AppCompatActivity

/**
 * Parental control screen — documented limit, not a working feature.
 *
 * The pipeline calls `apply_parental_control`, but that helper only re-runs the
 * filter index (`crates/dns-engine/src/pipeline.rs`), the policy engine reads
 * category lists that the app never fills, and safe-search rewriting is marked
 * "stub" in the same file. Offering switches here would be a false promise, so
 * the screen explains what is missing and what the user can do instead.
 */
class ParentalControlActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_settings)

        setSupportActionBar(findViewById(R.id.toolbar))
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = getString(R.string.parental_control)

        if (savedInstanceState == null) {
            supportFragmentManager.beginTransaction()
                .replace(R.id.settings_container, ParentalControlFragment())
                .commit()
        }
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    class ParentalControlFragment : androidx.preference.PreferenceFragmentCompat() {
        override fun onCreatePreferences(savedInstanceState: Bundle?, rootKey: String?) {
            setPreferencesFromResource(R.xml.preferences_parental, rootKey)
        }
    }
}
