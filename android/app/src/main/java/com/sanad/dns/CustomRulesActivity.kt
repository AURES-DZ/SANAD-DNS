package com.sanad.dns

import android.os.Bundle
import android.text.InputType
import android.view.LayoutInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.sanad.dns.databinding.ItemCustomRuleBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class CustomRulesActivity : AppCompatActivity() {

    private lateinit var binding: com.sanad.dns.databinding.ActivityCustomRulesBinding
    private val rules = mutableListOf<SanadManager.CustomRule>()
    private val adapter = RuleAdapter()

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

        loadCustomRules()
    }

    private fun manager(): SanadManager = SanadManager.getInstance(this)

    private fun loadCustomRules() {
        lifecycleScope.launch {
            val loaded = try {
                withContext(Dispatchers.IO) { manager().getCustomRules() }
            } catch (error: Throwable) {
                Toast.makeText(
                    this@CustomRulesActivity,
                    getString(R.string.rule_add_failed) + ": ${error.message}",
                    Toast.LENGTH_LONG
                ).show()
                emptyList()
            }
            rules.clear()
            rules.addAll(loaded)
            adapter.notifyDataSetChanged()
            if (rules.isEmpty()) {
                Toast.makeText(this@CustomRulesActivity, R.string.no_custom_rules, Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun showAddRuleDialog() {
        val padding = (16 * resources.displayMetrics.density).toInt()
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding, padding, 0)
        }

        val patternInput = EditText(this).apply {
            hint = getString(R.string.rule_pattern_hint)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setSingleLine()
        }
        val actionSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@CustomRulesActivity,
                android.R.layout.simple_spinner_dropdown_item,
                listOf("Block", "Allow")
            )
        }
        val commentInput = EditText(this).apply {
            hint = getString(R.string.rule_comment_hint)
            setSingleLine()
        }

        container.addView(patternInput)
        container.addView(actionSpinner)
        container.addView(commentInput)

        AlertDialog.Builder(this)
            .setTitle(R.string.add_custom_rule)
            .setView(container)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val pattern = patternInput.text.toString().trim()
                if (pattern.isEmpty()) {
                    Toast.makeText(
                        this@CustomRulesActivity,
                        R.string.rule_pattern_hint,
                        Toast.LENGTH_SHORT
                    ).show()
                    return@setPositiveButton
                }
                val action = if (actionSpinner.selectedItemPosition == 1) {
                    SanadManager.FilterAction.ALLOW
                } else {
                    SanadManager.FilterAction.BLOCK
                }
                addRule(pattern, action, commentInput.text.toString().trim())
            }
            .show()
    }

    private fun addRule(pattern: String, action: SanadManager.FilterAction, comment: String) {
        lifecycleScope.launch {
            val added = try {
                withContext(Dispatchers.IO) { manager().addCustomRule(pattern, action, comment) }
            } catch (error: Throwable) {
                false
            }
            Toast.makeText(
                this@CustomRulesActivity,
                if (added) R.string.rule_added else R.string.rule_add_failed,
                Toast.LENGTH_SHORT
            ).show()
            if (added) loadCustomRules()
        }
    }

    private fun confirmRemove(index: Int, rule: SanadManager.CustomRule) {
        AlertDialog.Builder(this)
            .setTitle(R.string.remove)
            .setMessage(getString(R.string.remove_rule_confirm, rule.pattern))
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.remove) { _, _ -> removeRule(index) }
            .show()
    }

    private fun removeRule(index: Int) {
        lifecycleScope.launch {
            val removed = try {
                withContext(Dispatchers.IO) { manager().removeCustomRule(index) }
            } catch (error: Throwable) {
                false
            }
            Toast.makeText(
                this@CustomRulesActivity,
                if (removed) R.string.rule_removed else R.string.rule_remove_failed,
                Toast.LENGTH_SHORT
            ).show()
            if (removed) loadCustomRules()
        }
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    private inner class RuleAdapter : RecyclerView.Adapter<RuleAdapter.Holder>() {

        inner class Holder(val item: ItemCustomRuleBinding) :
            RecyclerView.ViewHolder(item.root)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
            val item = ItemCustomRuleBinding.inflate(
                LayoutInflater.from(parent.context),
                parent,
                false
            )
            return Holder(item)
        }

        override fun getItemCount(): Int = rules.size

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val rule = rules[position]
            holder.item.tvRuleAction.text = rule.action.uppercase().ifEmpty { "BLOCK" }
            holder.item.tvRuleType.text = rule.ruleType
            holder.item.tvRulePattern.text = rule.pattern
            holder.item.tvRuleComment.text = rule.comment.orEmpty()
            holder.item.tvRuleComment.visibility =
                if (rule.comment.isNullOrBlank()) View.GONE else View.VISIBLE
            holder.item.btnDeleteRule.setOnClickListener {
                val index = holder.bindingAdapterPosition
                if (index != RecyclerView.NO_POSITION) {
                    confirmRemove(index, rules[index])
                }
            }
        }
    }
}
