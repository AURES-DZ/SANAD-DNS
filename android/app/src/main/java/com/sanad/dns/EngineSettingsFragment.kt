package com.sanad.dns

import android.content.SharedPreferences
import android.os.Bundle
import androidx.preference.PreferenceFragmentCompat
import com.google.android.material.snackbar.Snackbar

/**
 * Base fragment for settings screens that actually reach the engine.
 *
 * Every change re-renders `<filesDir>/sanad.yaml` ([AppConfig.writeConfig]) and
 * asks a running engine to reload it. The messages distinguish the three real
 * outcomes (write failed / engine not running / reload accepted) and never
 * claim that upstream, cache or rule changes are live, because
 * `SanadDnsEngine::reload_config` only refreshes the policy engine and the
 * query logger — the resolver, cache and filter index are built once in
 * `SanadDnsEngine::new` and need a protection restart.
 */
abstract class EngineSettingsFragment : PreferenceFragmentCompat() {

    protected abstract fun preferencesResource(): Int

    private var registered = false

    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> applyToEngine() }

    override fun onCreatePreferences(savedInstanceState: Bundle?, rootKey: String?) {
        // The app reads and writes `sanad_prefs` (AppConfig.PREFS_NAME). Without
        // this the preference framework would use `<package>_preferences`, so a
        // setting edited here would never reach the generated engine config.
        preferenceManager.sharedPreferencesName = AppConfig.PREFS_NAME
        setPreferencesFromResource(preferencesResource(), rootKey)
    }

    override fun onResume() {
        super.onResume()
        register(true)
    }

    override fun onPause() {
        register(false)
        super.onPause()
    }

    private fun register(on: Boolean) {
        if (on == registered) return
        val prefs = preferenceManager.sharedPreferences ?: return
        if (on) {
            prefs.registerOnSharedPreferenceChangeListener(listener)
        } else {
            prefs.unregisterOnSharedPreferenceChangeListener(listener)
        }
        registered = on
    }

    private fun applyToEngine() {
        val context = context ?: return
        val written = AppConfig.writeConfig(context)
        val manager = SanadManager.getInstance(context)
        val reloaded = manager.reloadConfig()

        val message = when {
            written.isFailure ->
                getString(R.string.settings_save_failed, written.exceptionOrNull()?.message ?: "")
            !manager.isRunning() ->
                getString(R.string.settings_saved_not_running)
            reloaded ->
                getString(R.string.settings_saved_reloaded)
            else ->
                getString(R.string.settings_saved_restart)
        }
        Snackbar.make(requireView(), message, Snackbar.LENGTH_LONG).show()
    }
}
