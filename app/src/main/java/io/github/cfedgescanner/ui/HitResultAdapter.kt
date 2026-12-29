package io.github.cfedgescanner.ui

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import io.github.cfedgescanner.R
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.databinding.ItemHitResultBinding
import io.github.cfedgescanner.model.HitResult

/**
 * Compact Apple HIG / Linear style RecyclerView adapter for discovered edge hits.
 * 紧凑型命中节点列表适配器：按家宽/纯 IPv4 机房/IPv6 出口/广播/CF 官方/假出口与风险分清晰标识。
 */
class HitResultAdapter(
    private val onItemClick: (HitResult) -> Unit
) : ListAdapter<HitResult, HitResultAdapter.HitViewHolder>(DiffCallback) {

    @Volatile
    var maxTlsMs: Int = ProbeParser.DEFAULT_MAX_TLS_MS
        set(value) {
            if (field != value) {
                field = value
                notifyDataSetChanged()
            }
        }

    @Volatile
    var inPoolIps: Set<String> = emptySet()
        set(value) {
            if (field != value) {
                field = value
                notifyDataSetChanged()
            }
        }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): HitViewHolder {
        val binding = ItemHitResultBinding.inflate(
            LayoutInflater.from(parent.context), parent, false
        )
        return HitViewHolder(binding, onItemClick)
    }

    override fun onBindViewHolder(holder: HitViewHolder, position: Int) {
        holder.bind(getItem(position), maxTlsMs, inPoolIps)
    }

    class HitViewHolder(
        private val binding: ItemHitResultBinding,
        private val onItemClick: (HitResult) -> Unit
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(item: HitResult, maxTlsMs: Int, inPoolIps: Set<String>) {
            val ctx = binding.root.context
            val isSlow = item.isSlow(maxTlsMs)
            binding.tvEndpoint.text = item.endpoint
            binding.tvLatency.text = ctx.getString(R.string.latency_format, item.tlsMs)
            binding.tvLatency.setTextColor(
                ContextCompat.getColor(ctx, if (isSlow) R.color.pill_amber_fg else R.color.text_secondary)
            )
            binding.cardHit.alpha = if (item.isSelfExit || item.cfShieldBlocked) 0.55f else 1.0f

            // Node type / CF official / self-exit / CF shield badge
            when {
                item.isSelfExit -> {
                    binding.tvTypeBadge.setText(R.string.badge_self_exit)
                    binding.tvTypeBadge.setBackgroundResource(R.drawable.bg_pill_red)
                    binding.tvTypeBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_red_fg))
                }
                item.cfShieldBlocked -> {
                    binding.tvTypeBadge.setText(R.string.badge_cf_shield_blocked)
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

            // Show explicit Broadcast badge on non-residential broadcast DC exits as well (fixes R1 #6)
            val showDcBroadcastBadge = !item.isSelfExit && !item.isCfOfficial && !item.isResidential && item.isBroadcast
            binding.tvBroadcastBadge.visibility = if (showDcBroadcastBadge) View.VISIBLE else View.GONE

            // Risk score badge (R00..R99 vs unknown R--)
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

            // Exit IP family badge (distinguishes pure IPv4 direct exit from IPv6/dual-stack)
            if (item.exitIp.isNotBlank()) {
                binding.tvIpFamilyBadge.visibility = View.VISIBLE
                if (item.isIpv6Exit) {
                    binding.tvIpFamilyBadge.setText(R.string.badge_ipv6)
                    binding.tvIpFamilyBadge.setBackgroundResource(R.drawable.bg_pill_amber)
                    binding.tvIpFamilyBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_amber_fg))
                } else {
                    binding.tvIpFamilyBadge.setText(R.string.badge_ipv4)
                    binding.tvIpFamilyBadge.setBackgroundResource(R.drawable.bg_pill_neutral)
                    binding.tvIpFamilyBadge.setTextColor(ContextCompat.getColor(ctx, R.color.pill_neutral_fg))
                }
            } else {
                binding.tvIpFamilyBadge.visibility = View.GONE
            }

            // Colo badge
            if (item.colo.isNotBlank()) {
                binding.tvColoBadge.visibility = View.VISIBLE
                binding.tvColoBadge.text = item.colo
            } else {
                binding.tvColoBadge.visibility = View.GONE
            }

            binding.tvWsBadge.visibility = if (item.wsOk) View.VISIBLE else View.GONE
            binding.tvSlowBadge.visibility = if (isSlow) View.VISIBLE else View.GONE
            binding.tvNewBadge.visibility = if (item.isNewDiscovery && !item.isSelfExit && !item.cfShieldBlocked) View.VISIBLE else View.GONE
            binding.tvInPoolBadge.visibility = if (inPoolIps.isNotEmpty() && item.ip in inPoolIps) View.VISIBLE else View.GONE
            binding.tvUploadedBadge.visibility = if (item.uploaded) View.VISIBLE else View.GONE

            // Explicit real exit country + risk unknown indicator + ASN + Org + exit IP
            val parts = ArrayList<String>(5)
            when {
                item.realCountry.isNotBlank() ->
                    parts.add(ctx.getString(R.string.meta_exit_country, item.realCountry.uppercase()))
                item.colo.isNotBlank() ->
                    parts.add(ctx.getString(R.string.meta_colo_exit_unknown, item.colo.uppercase()))
            }
            if (item.fraudScore !in 0..100 && !item.isSelfExit) {
                parts.add(
                    if (item.isIpv6Exit) {
                        ctx.getString(R.string.meta_ipv6_score_omitted)
                    } else {
                        ctx.getString(R.string.meta_risk_unknown)
                    }
                )
            }
            if (item.asn > 0) parts.add("AS${item.asn}")
            if (item.org.isNotBlank()) parts.add(item.org)
            if (item.exitIp.isNotBlank() && item.exitIp != item.ip) {
                parts.add("→ ${item.exitIp}")
            }
            binding.tvOrgInfo.text = if (parts.isNotEmpty()) {
                parts.joinToString(" · ")
            } else {
                "-"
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
