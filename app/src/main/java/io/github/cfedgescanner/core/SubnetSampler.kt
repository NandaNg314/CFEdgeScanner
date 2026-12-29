package io.github.cfedgescanner.core

import kotlin.math.min
import kotlin.random.Random

/**
 * Cross-/24 randomized sampler without replacement.
 * Maps large prefixes to virtual /24 buckets without exploding memory, shuffles across
 * distinct /24 blocks first, and picks random host octets inside each /24 to eliminate
 * sequential scanning signatures.
 * 跨 /24 随机打散无放回抽样器：虚拟分桶防 OOM，先打散不同 /24 再抽随机主机，杜绝连续顺序扫描。
 */
object SubnetSampler {

    private sealed class BucketSource {
        abstract val bucketCount: Long

        /** Represents CIDR with prefixLen <= 24 as a contiguous range of virtual /24 blocks. */
        data class Virtual24Range(
            val firstSubnet24: Long, // high 24 bits (network ushr 8)
            val count24: Long
        ) : BucketSource() {
            override val bucketCount: Long get() = count24
        }

        /** Represents CIDR with prefixLen > 24 (/25../32) as a single small bucket. */
        data class SmallSubnet(
            val startIp: Long,
            val endIp: Long
        ) : BucketSource() {
            override val bucketCount: Long get() = 1L
        }
    }

    /**
     * Samples up to [maxCount] unique public non-excluded IPv4 addresses from [cidrStrings],
     * skipping any IP in [cooldownIps].
     */
    fun sampleAcross24(
        cidrStrings: List<String>,
        maxCount: Int,
        cooldownIps: Set<String> = emptySet(),
        random: Random = Random.Default,
        allowCfOfficial: Boolean = false
    ): List<String> {
        if (maxCount <= 0 || cidrStrings.isEmpty()) return emptyList()

        val sources = buildSources(cidrStrings, allowCfOfficial)
        if (sources.isEmpty()) return emptyList()

        val totalBuckets = sources.sumOf { it.bucketCount }
        if (totalBuckets <= 0L) return emptyList()

        val cooldownLongs = HashSet<Long>(cooldownIps.size * 2)
        for (ip in cooldownIps) {
            IpFilter.parseIpv4ToLong(ip)?.let { cooldownLongs.add(it) }
        }

        val sampledLongs = LinkedHashSet<Long>(min(maxCount, 8192))

        // Select up to min(totalBuckets, max(maxCount, 4096)) distinct bucket indices randomly
        // so that each round visits completely different /24 subnets without holding huge arrays.
        val bucketPoolTarget = min(totalBuckets, maxOf(maxCount.toLong() * 2L, 4096L)).toInt()
        val chosenBucketIndices = pickDistinctBucketIndices(totalBuckets, bucketPoolTarget, random)
        if (chosenBucketIndices.isEmpty()) return emptyList()

        // Track per-bucket already tried host offsets to guarantee no duplicates across rounds.
        val exhaustedBuckets = HashSet<Long>()
        val perBucketHostCursor = HashMap<Long, ArrayDeque<Long>>()

        var activeBuckets = chosenBucketIndices.toMutableList()
        var safetyRounds = 0
        val maxRounds = 256

        while (sampledLongs.size < maxCount && activeBuckets.isNotEmpty() && safetyRounds < maxRounds) {
            safetyRounds++
            // Re-shuffle bucket order every round for cross-/24 diversity
            activeBuckets.shuffle(random)
            val nextRoundBuckets = ArrayList<Long>(activeBuckets.size)

            for (globalBucketIdx in activeBuckets) {
                if (sampledLongs.size >= maxCount) break
                if (globalBucketIdx in exhaustedBuckets) continue

                val candidate = nextHostFromBucket(
                    globalBucketIdx = globalBucketIdx,
                    sources = sources,
                    cursorMap = perBucketHostCursor,
                    cooldownLongs = cooldownLongs,
                    sampledLongs = sampledLongs,
                    random = random,
                    allowCfOfficial = allowCfOfficial
                )

                if (candidate != null) {
                    sampledLongs.add(candidate)
                    nextRoundBuckets.add(globalBucketIdx)
                } else {
                    exhaustedBuckets.add(globalBucketIdx)
                    perBucketHostCursor.remove(globalBucketIdx)
                }
            }

            activeBuckets = nextRoundBuckets
        }

        return sampledLongs.map { IpFilter.longToIpv4(it) }
    }

    /**
     * Deep-dive sampling in the same /24 subnet as a hit IP (used in NORMAL profile).
     * Picks up to [count] randomized, unscanned, scannable host IPs in that /24.
     * NORMAL 档命中 /24 后的同段随机深挖，默认随机抽取 16 个未扫主机 IP。
     */
    fun sampleDeepDiveInSame24(
        hitIp: String,
        count: Int = 16,
        excludedIps: Set<String> = emptySet(),
        random: Random = Random.Default,
        allowCfOfficial: Boolean = false
    ): List<String> {
        if (count <= 0) return emptyList()
        val ipLong = IpFilter.parseIpv4ToLong(hitIp) ?: return emptyList()
        val subnetBase = ipLong and 0xFFFFFF00L

        val excludedLongs = HashSet<Long>(excludedIps.size + 2)
        excludedLongs.add(ipLong)
        for (ex in excludedIps) {
            IpFilter.parseIpv4ToLong(ex)?.let { excludedLongs.add(it) }
        }

        val candidates = ArrayList<Long>(254)
        for (host in 1..254) {
            val candidate = subnetBase or host.toLong()
            if (candidate !in excludedLongs && IpFilter.isScannableIp(candidate, allowCfOfficial)) {
                candidates.add(candidate)
            }
        }
        candidates.shuffle(random)
        return candidates.take(count).map { IpFilter.longToIpv4(it) }
    }

    private fun buildSources(cidrStrings: List<String>, allowCfOfficial: Boolean): List<BucketSource> {
        val uniqueBlocks = LinkedHashSet<CidrBlock>()
        for (raw in cidrStrings) {
            val block = IpFilter.parseCidr(raw) ?: continue
            if (block.prefixLen !in 8..32) continue
            if (IpFilter.isCompletelyExcluded(block, allowCfOfficial)) continue
            uniqueBlocks.add(block)
        }

        val sources = ArrayList<BucketSource>(uniqueBlocks.size)
        for (block in uniqueBlocks) {
            if (block.prefixLen <= 24) {
                val first24 = block.network ushr 8
                val count24 = 1L shl (24 - block.prefixLen)
                sources.add(BucketSource.Virtual24Range(first24, count24))
            } else {
                // For /25../30 skip network and broadcast; for /31../32 keep all addresses
                val start = if (block.prefixLen <= 30) block.network + 1L else block.network
                val end = if (block.prefixLen <= 30) block.broadcast - 1L else block.broadcast
                if (start <= end) {
                    sources.add(BucketSource.SmallSubnet(start, end))
                }
            }
        }
        return sources
    }

    private fun pickDistinctBucketIndices(
        totalBuckets: Long,
        targetCount: Int,
        random: Random
    ): List<Long> {
        val count = min(totalBuckets, targetCount.toLong()).toInt()
        if (count <= 0) return emptyList()

        // Small space: direct list shuffle
        if (totalBuckets <= 16384L) {
            val all = ArrayList<Long>(totalBuckets.toInt())
            for (i in 0 until totalBuckets.toInt()) {
                all.add(i.toLong())
            }
            all.shuffle(random)
            return if (count < all.size) all.subList(0, count) else all
        }

        // Large space (e.g., multiple /10 or /12 CIDRs): Floyd's random sampling without replacement
        val picked = LinkedHashSet<Long>(count * 2)
        val n = totalBuckets
        for (j in (n - count) until n) {
            val t = random.nextLong(j + 1L)
            if (!picked.add(t)) {
                picked.add(j)
            }
        }
        val list = picked.toMutableList()
        list.shuffle(random)
        return list
    }

    private fun nextHostFromBucket(
        globalBucketIdx: Long,
        sources: List<BucketSource>,
        cursorMap: MutableMap<Long, ArrayDeque<Long>>,
        cooldownLongs: Set<Long>,
        sampledLongs: Set<Long>,
        random: Random,
        allowCfOfficial: Boolean
    ): Long? {
        val queue = cursorMap.getOrPut(globalBucketIdx) {
            buildShuffledHostsForBucket(globalBucketIdx, sources, random, allowCfOfficial)
        }
        while (queue.isNotEmpty()) {
            val ipLong = queue.removeFirst()
            if (ipLong in cooldownLongs) continue
            if (ipLong in sampledLongs) continue
            if (!IpFilter.isScannableIp(ipLong, allowCfOfficial)) continue
            return ipLong
        }
        return null
    }

    private fun buildShuffledHostsForBucket(
        globalBucketIdx: Long,
        sources: List<BucketSource>,
        random: Random,
        allowCfOfficial: Boolean
    ): ArrayDeque<Long> {
        var remaining = globalBucketIdx
        for (source in sources) {
            if (remaining < source.bucketCount) {
                return when (source) {
                    is BucketSource.Virtual24Range -> {
                        val subnetBase = (source.firstSubnet24 + remaining) shl 8
                        // Quick check: if entire /24 is inside excluded CIDR, return empty queue
                        val block24 = CidrBlock(subnetBase, 24)
                        if (IpFilter.isCompletelyExcluded(block24, allowCfOfficial)) {
                            ArrayDeque(0)
                        } else {
                            // Pick hosts 1..254 in randomized non-sequential order
                            val hosts = IntArray(254) { it + 1 }
                            shuffleWithAdjacentAvoidance(hosts, random)
                            val dq = ArrayDeque<Long>(hosts.size)
                            for (h in hosts) {
                                dq.addLast(subnetBase or h.toLong())
                            }
                            dq
                        }
                    }
                    is BucketSource.SmallSubnet -> {
                        val size = (source.endIp - source.startIp + 1L).toInt().coerceAtMost(256)
                        val list = LongArray(size) { source.startIp + it }
                        for (i in list.lastIndex downTo 1) {
                            val j = random.nextInt(i + 1)
                            val tmp = list[i]
                            list[i] = list[j]
                            list[j] = tmp
                        }
                        val dq = ArrayDeque<Long>(list.size)
                        for (ip in list) dq.addLast(ip)
                        dq
                    }
                }
            }
            remaining -= source.bucketCount
        }
        return ArrayDeque(0)
    }

    /**
     * Fisher-Yates shuffle plus single pass swap to break accidental +1/-1 neighbors inside a /24.
     */
    private fun shuffleWithAdjacentAvoidance(arr: IntArray, random: Random) {
        for (i in arr.lastIndex downTo 1) {
            val j = random.nextInt(i + 1)
            val tmp = arr[i]
            arr[i] = arr[j]
            arr[j] = tmp
        }
        if (arr.size >= 4) {
            for (i in 1 until arr.size) {
                if (kotlin.math.abs(arr[i] - arr[i - 1]) == 1) {
                    val swapIdx = (i + arr.size / 2) % arr.size
                    if (swapIdx != i && swapIdx != i - 1) {
                        val tmp = arr[i]
                        arr[i] = arr[swapIdx]
                        arr[swapIdx] = tmp
                    }
                }
            }
        }
    }
}
