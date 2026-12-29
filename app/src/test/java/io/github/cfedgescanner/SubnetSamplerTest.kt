package io.github.cfedgescanner

import io.github.cfedgescanner.core.IpFilter
import io.github.cfedgescanner.core.SubnetSampler
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs
import kotlin.random.Random

class SubnetSamplerTest {

    @Test
    fun samplesAcrossDistinct24SubnetsWithoutSequentialNeighbors() {
        val cidrs = listOf("118.200.0.0/18", "203.116.0.0/19")
        val sampled = SubnetSampler.sampleAcross24(
            cidrStrings = cidrs,
            maxCount = 200,
            cooldownIps = emptySet(),
            random = Random(2026L)
        )

        assertEquals(200, sampled.size)
        assertEquals(200, sampled.toSet().size)

        // All 200 samples must come from 200 distinct /24 subnets since there are 96 available /24s+?
        // /18 = 64 /24s, /19 = 32 /24s => 96 distinct /24s total.
        // In every consecutive pair, adjacent samples must NOT share the same /24 or be +/-1 sequential IPs.
        val subnet24Set = HashSet<Long>()
        var consecutiveSequentialCount = 0
        var prevLong = -10L
        var prev24 = -1L

        for (ip in sampled) {
            assertTrue("Sampled IP must be scannable: $ip", IpFilter.isScannableIp(ip))
            val ipLong = IpFilter.parseIpv4ToLong(ip)!!
            val s24 = ipLong ushr 8
            subnet24Set.add(s24)
            if (s24 == prev24 || abs(ipLong - prevLong) == 1L) {
                consecutiveSequentialCount++
            }
            prevLong = ipLong
            prev24 = s24
        }

        // All 96 /24 blocks should be covered before any /24 is revisited
        assertEquals(96, subnet24Set.size)
        assertEquals("Should have zero adjacent sequential IPs", 0, consecutiveSequentialCount)
    }

    @Test
    fun respectsCooldownExclusionSet() {
        val cidr = listOf("118.200.5.0/24")
        val cooldown = (1..240).map { "118.200.5.$it" }.toSet()

        val sampled = SubnetSampler.sampleAcross24(
            cidrStrings = cidr,
            maxCount = 50,
            cooldownIps = cooldown,
            random = Random(42L)
        )

        // Only hosts 241..254 remain (14 hosts)
        assertEquals(14, sampled.size)
        for (ip in sampled) {
            assertFalse("Cooldown IP must be excluded: $ip", ip in cooldown)
        }
    }

    @Test
    fun samplesLargePrefixWithoutMemoryExplosion() {
        // /12 covers 4096 /24 subnets (~1M IPs); /10 covers 16384 /24 subnets (~4M IPs)
        val cidrs = listOf("45.128.0.0/11") // 8192 /24s
        val sampled = SubnetSampler.sampleAcross24(
            cidrStrings = cidrs,
            maxCount = 1500,
            cooldownIps = emptySet(),
            random = Random(77L)
        )
        assertEquals(1500, sampled.size)
        val distinct24 = sampled.map { IpFilter.parseIpv4ToLong(it)!! ushr 8 }.toSet()
        assertEquals(1500, distinct24.size)
    }

    @Test
    fun deepDiveSamples16UniqueHostsInsideSame24() {
        val hitIp = "118.200.42.10"
        val excluded = setOf("118.200.42.11", "118.200.42.12", "118.200.42.200")
        val extras = SubnetSampler.sampleDeepDiveInSame24(
            hitIp = hitIp,
            count = 16,
            excludedIps = excluded,
            random = Random(99L)
        )

        assertEquals(16, extras.size)
        assertEquals(16, extras.toSet().size)
        for (ip in extras) {
            assertTrue("Deep dive IP must remain in same /24: $ip", ip.startsWith("118.200.42."))
            assertFalse("Must exclude original hit IP", ip == hitIp)
            assertFalse("Must exclude already tested IP: $ip", ip in excluded)
            assertTrue("Must be scannable public IP", IpFilter.isScannableIp(ip))
        }
    }
}
