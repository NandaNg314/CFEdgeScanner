package io.github.cfedgescanner.ui

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import io.github.cfedgescanner.R
import io.github.cfedgescanner.databinding.ItemHitResultBinding
import io.github.cfedgescanner.model.HitResult

/**
 * Compact Apple HIG / Linear style RecyclerView adapter for discovered edge hits.
 * 紧凑型命中节点列表适配器：按家宽/广播/机房/假出口与风险分清晰标识。
 */
class HitResultAdapter(
    private val onItemClick: (HitResult) -> Unit
) : ListAdapter<HitResult, HitResultAdapter.HitViewHolder>(DiffCallback) {

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): HitViewHolder {
        val binding = ItemHitResultBinding.inflate(
            LayoutInflater.from(parent.context), parent, false
        )
        return HitViewHolder(binding, onItemClick)
    }

    override fun onBindViewHolder(holder: HitViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    class HitViewHolder(
        private val binding: ItemHitResultBinding,
        private val onItemClick: (HitResult) -> Unit
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(item: HitResult) {
            val ctx = binding.root.context
            binding.tvEndpoint.text = item.endpoint
            binding.tvLatency.text = ctx.getString(R.string.latency_format, item.tlsMs)
            binding.cardHit.alpha = if (item.isSelfExit) 0.55f else 1.0f

            // Node type / CF official / self-exit badge
            when {
                item.isSelfExit -> {
                    binding.tvTypeBadge.setText(R.string.badge_self_exit)
                    binding.tvTypeBadge.setBackgroundResource(R.drawable.bg_pill_red)
                    binding.tvTypeBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_red_fg))
                }
                item.isCfOfficial -> {
                    binding.tvTypeBadge.setText(R.string.badge_cf_official)
                    binding.tvTypeBadge.setBackgroundResource(R.drawable.bg_pill_amber)
                    binding.tvTypeBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_amber_fg))
                }
                item.isTrueResidential -> {
                    binding.tvTypeBadge.setText(R.string.badge_residential)
                    binding.tvTypeBadge.setBackgroundResource(R.drawable.bg_pill_green)
                    binding.tvTypeBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_green_fg))
                }
                item.isResidential && item.isBroadcast -> {
                    binding.tvTypeBadge.setText(R.string.badge_broadcast)
                    binding.tvTypeBadge.setBackgroundResource(R.drawable.bg_pill_amber)
                    binding.tvTypeBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_amber_fg))
                }
                else -> {
                    binding.tvTypeBadge.setText(R.string.badge_datacenter)
                    binding.tvTypeBadge.setBackgroundResource(R.drawable.bg_pill_neutral)
                    binding.tvTypeBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_neutral_fg))
                }
            }

            // Risk score badge (R00..R99)
            if (item.fraudScore in 0..100) {
                binding.tvRiskBadge.text = ctx.getString(R.string.risk_format, item.fraudScore)
                when {
                    item.fraudScore <= 30 -> {
                        binding.tvRiskBadge.setBackgroundResource(R.drawable.bg_pill_green)
                        binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_green_fg))
                    }
                    item.fraudScore <= 60 -> {
                        binding.tvRiskBadge.setBackgroundResource(R.drawable.bg_pill_amber)
                        binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_amber_fg))
                    }
                    else -> {
                        binding.tvRiskBadge.setBackgroundResource(R.drawable.bg_pill_red)
                        binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_red_fg))
                    }
                }
            } else {
                binding.tvRiskBadge.setText(R.string.risk_unknown)
                binding.tvRiskBadge.setBackgroundResource(R.drawable.bg_pill_neutral)
                binding.tvRiskBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_neutral_fg))
            }

            // Colo badge
            if (item.colo.isNotBlank()) {
                binding.tvColoBadge.visibility = View.VISIBLE
                binding.tvColoBadge.text = item.colo
            } else {
                binding.tvColoBadge.visibility = View.GONE
            }

            binding.tvWsBadge.visibility = if (item.wsOk) View.VISIBLE else View.GONE
            binding.tvUploadedBadge.visibility = if (item.uploaded) View.VISIBLE else View.GONE

            // Exit country + ASN + Org metadata line
            val parts = ArrayList<String>(4)
            if (item.realCountry.isNotBlank()) parts.add(item.realCountry.uppercase())
            if (item.asn > 0) parts.add("AS${item.asn}")
            if (item.org.isNotBlank()) parts.add(item.org)
            if (item.exitIp.isNotBlank() && item.exitIp != item.ip) {
                parts.add("→ ${item.exitIp}")
            }
            binding.tvOrgInfo.text = if (parts.isNotEmpty()) {
                parts.joinToString(" · ")
            } else {
                item.colo.ifEmpty { "-" }
            }

            binding.root.setOnClickListener { onItemClick(item) }
        }
    }

    private object DiffCallback : DiffUtil.ItemCallback<HitResult>() {
        override fun areItemsTheSame(oldItem: HitResult, newItem: HitResult): Boolean =
            oldItem.endpoint == newItem.endpoint

        override fun areContentsTheSame(oldItem: HitResult, newItem: HitResult): Boolean =
            oldItem == newItem
    }
}
