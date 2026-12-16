package com.sanad.dns

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import com.sanad.dns.databinding.ItemCustomRuleBinding

/** Row adapter for the custom-rule list (previously the adapter was commented out). */
class CustomRuleAdapter(
    private val onDelete: (RuleEntry) -> Unit
) : RecyclerView.Adapter<CustomRuleAdapter.Holder>() {

    private val items = mutableListOf<RuleEntry>()

    fun submit(rules: List<RuleEntry>) {
        items.clear()
        items.addAll(rules)
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemCustomRuleBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return Holder(binding)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(items[position])
    }

    override fun getItemCount(): Int = items.size

    inner class Holder(private val binding: ItemCustomRuleBinding) : RecyclerView.ViewHolder(binding.root) {

        fun bind(entry: RuleEntry) {
            val context = binding.root.context
            val allow = RuleSyntax.isAllow(entry.line)
            binding.tvRuleAction.text = context.getString(if (allow) R.string.action_allow else R.string.action_block)
            binding.tvRuleAction.setTextColor(
                context.getColor(if (allow) R.color.status_running else R.color.status_stopped)
            )
            binding.tvRuleType.text = context.getString(R.string.rule_type_domain)
            binding.tvRulePattern.text = entry.line
            binding.tvRuleComment.text = entry.comment.ifBlank { context.getString(R.string.rule_no_comment) }
            binding.btnDeleteRule.setOnClickListener { onDelete(entry) }
        }
    }
}
