package com.sanad.dns

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import com.sanad.dns.databinding.ItemQueryLogBinding

/**
 * Row adapter for the query log. Previously the RecyclerView had no adapter at
 * all, so the loaded rows were discarded ("Update adapter with entries").
 */
class QueryLogAdapter : RecyclerView.Adapter<QueryLogAdapter.Holder>() {

    private val items = mutableListOf<QueryLogEntry>()

    fun submit(entries: List<QueryLogEntry>) {
        items.clear()
        items.addAll(entries)
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
        val binding = ItemQueryLogBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return Holder(binding)
    }

    override fun onBindViewHolder(holder: Holder, position: Int) {
        holder.bind(items[position])
    }

    override fun getItemCount(): Int = items.size

    class Holder(private val binding: ItemQueryLogBinding) : RecyclerView.ViewHolder(binding.root) {

        fun bind(entry: QueryLogEntry) {
            val context = binding.root.context
            binding.tvDomain.text = entry.domain.ifBlank { "(no domain)" }
            binding.tvQtype.text = entry.qtype
            binding.tvClientIp.text = entry.clientIp.ifBlank { "-" }
            binding.tvProtocol.text = entry.protocol
            binding.tvTime.text = clockOf(entry.timestamp)
            binding.tvLatency.text = "${entry.latencyMs} ms"
            if (entry.blocked) {
                binding.tvResult.text = context.getString(R.string.blocked)
                binding.tvResult.setTextColor(context.getColor(R.color.status_stopped))
                binding.ivStatus.setImageResource(R.drawable.ic_vpn_off)
            } else if (entry.cached) {
                binding.tvResult.text = context.getString(R.string.cached)
                binding.tvResult.setTextColor(context.getColor(R.color.text_secondary))
                binding.ivStatus.setImageResource(R.drawable.ic_refresh)
            } else {
                binding.tvResult.text = context.getString(R.string.allowed)
                binding.tvResult.setTextColor(context.getColor(R.color.status_running))
                binding.ivStatus.setImageResource(R.drawable.ic_vpn)
            }
        }

        /** RFC3339 timestamps from serde: show HH:mm:ss without pulling java.time (minSdk 24). */
        private fun clockOf(timestamp: String): String {
            return if (timestamp.length >= 19 && timestamp[10] == 'T') {
                timestamp.substring(11, 19)
            } else {
                timestamp
            }
        }
    }
}
