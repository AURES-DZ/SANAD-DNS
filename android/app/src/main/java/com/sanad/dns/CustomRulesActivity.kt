package com.sanad.dns

import android.os.Bundle
import android.text.InputType
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import com.google.android.material.snackbar.Snackbar

/**
 * Custom rules screen.
 *
 * Rules are stored by the app ([AppConfig]) and rendered into
 * `filtering.customRules` of the generated `sanad.yaml`; `SanadDnsEngine::new`
 * indexes them with the AdGuard parser. `reload_config` does **not** rebuild the
 * filter index, so a running engine keeps the old set: the screen says
 * "restart protection to apply" instead of pretending the rule is live.
 *
 * The JNI `addCustomRule/removeCustomRule/getCustomRules` entry points stay
 * stubs (they now return an explicit unsupported error) and are not used.
 */
class CustomRulesActivity : AppCompatActivity() {

    private lateinit var binding: com.sanad.dns.databinding.ActivityCustomRulesBinding
    private val adapter = CustomRuleAdapter { rule -> deleteRule(rule) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = com.sanad.dns.databinding.ActivityCustomRulesBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setSupportActionBar(binding.toolbar)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = getString(R.string.custom_rules)

        binding.rvCustomRules.layoutManager = LinearLayoutManager(this)
        binding.rvCustomRules.adapter = adapter
        binding.btnAddRule.setOnClickListener { showAddRuleDialog() }
    }

    override fun onResume() {
        super.onResume()
        loadRules()
    }

    private fun loadRules() {
        val rules = AppConfig.rules(this)
        adapter.submit(rules)
        binding.rvCustomRules.visibility = if (rules.isEmpty()) View.GONE else View.VISIBLE
    }

    private fun showAddRuleDialog() {
        val input = EditText(this).apply {
            hint = getString(R.string.rule_pattern_hint)
            inputType = InputType.TYPE_CLASS_TEXT
            isSingleLine = true
        }
        val comment = EditText(this).apply {
            hint = getString(R.string.rule_comment_hint)
            inputType = InputType.TYPE_CLASS_TEXT
            isSingleLine = true
        }
        val allow = CheckBox(this).apply {
            text = getString(R.string.rule_allow_exception)
        }
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (24 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad, pad, 0)
            addView(input, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            addView(comment, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            addView(allow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }

        AlertDialog.Builder(this)
            .setTitle(R.string.add_custom_rule)
            .setView(container)
            .setPositiveButton(R.string.save) { _, _ -> saveRule(input.text.toString(), comment.text.toString(), allow.isChecked) }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun saveRule(rawDomain: String, comment: String, allow: Boolean) {
        val line = if (allow) RuleSyntax.allowLine(rawDomain) else RuleSyntax.blockLine(rawDomain)
        if (line == null) {
            Toast.makeText(this, getString(R.string.rule_invalid_domain), Toast.LENGTH_LONG).show()
            return
        }
        if (!AppConfig.addRule(this, RuleEntry(line, comment.trim()))) {
            Toast.makeText(this, getString(R.string.rule_duplicate), Toast.LENGTH_LONG).show()
            return
        }
        val written = AppConfig.writeConfig(this)
        loadRules()
        val message = if (written.isSuccess) {
            getString(R.string.rule_saved_restart)
        } else {
            getString(R.string.rule_save_failed, written.exceptionOrNull()?.message ?: "")
        }
        Snackbar.make(binding.root, message, Snackbar.LENGTH_LONG).show()
    }

    private fun deleteRule(rule: RuleEntry) {
        AppConfig.removeRule(this, rule.line)
        AppConfig.writeConfig(this)
        loadRules()
        Snackbar.make(binding.root, getString(R.string.rule_saved_restart), Snackbar.LENGTH_LONG).show()
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }
}
