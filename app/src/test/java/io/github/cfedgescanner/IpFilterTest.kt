package io.github.cfedgescanner

import io.github.cfedgescanner.core.IpFilter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IpFilterTest {

    @Test
    fun rejectsInvalidIpv4Formats() {
        val invalid = listOf(
            "", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4",
            "1.02.3.4", "-1.2.3.4", "2001:db8::1", "abc.def.ghi.jkl"
        )
        for (ip in invalid) {
            assertFalse("Expected invalid IPv4: $ip", IpFilter.isValidIpv4(ip))
            assertNull(IpFilter.parseIpv4ToLong(ip))
        }
        assertTrue(IpFilter.isValidIpv4("203.116.12.34"))
    }

    @Test
    fun excludesAllNonPublicRanges() {
        val nonPublicSamples = listOf(
            "0.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.10",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.5",
            "203.0.113.5",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255"
        )
        for (ip in nonPublicSamples) {
            assertFalse("Expected non-public IP to be excluded: $ip", IpFilter.isScannableIp(ip))
        }
    }

    @Test
    fun excludesAll15CloudflareOfficialIpv4Cidrs() {
        assertEquals(15, IpFilter.CLOUDFLARE_IPV4_CIDR_STRINGS.size)
        assertEquals(15, IpFilter.CLOUDFLARE_CIDRS.size)

        for (cidr in IpFilter.CLOUDFLARE_CIDRS) {
            val firstHost = cidr.network + 1L
            val lastHost = cidr.broadcast - 1L
            assertFalse(
                "Expected CF first host excluded: ${IpFilter.longToIpv4(firstHost)}",
                IpFilter.isScannableIp(firstHost)
            )
            assertFalse(
                "Expected CF last host excluded: ${IpFilter.longToIpv4(lastHost)}",
                IpFilter.isScannableIp(lastHost)
            )
        }

        // Control public ISP IP should be allowed
        assertTrue(IpFilter.isScannableIp("118.200.12.34"))

        // Optional allowCfOfficial permits official CF ranges while still blocking non-public & public DNS
        assertTrue(IpFilter.isScannableIp("104.16.10.20", allowCfOfficial = true))
        assertTrue(IpFilter.isCloudflareOfficial("104.16.10.20"))
        assertFalse(IpFilter.isScannableIp("1.1.1.1", allowCfOfficial = true))
        assertFalse(IpFilter.isScannableIp("192.168.1.1", allowCfOfficial = true))
    }

    @Test
    fun excludesAll30PublicDnsIpsIncludingWorkerList() {
        assertEquals(30, IpFilter.PUBLIC_DNS_IPS.size)
        for (workerExtra in listOf("2.2.2.2", "4.2.2.1", "4.2.2.2", "76.76.2.0", "76.76.10.0")) {
            assertTrue("Expected Worker DNS included: $workerExtra", workerExtra in IpFilter.PUBLIC_DNS_IPS)
        }
        for (dnsIp in IpFilter.PUBLIC_DNS_IPS) {
            assertFalse("Expected public DNS excluded: $dnsIp", IpFilter.isScannableIp(dnsIp))
        }
        // Adjacent non-DNS IP should still be allowed
        assertTrue(IpFilter.isScannableIp("8.8.8.9"))
    }

    @Test
    fun parsesCustomTargetsAcrossAsnCidrIpPortAndCsv() {
        val raw = """
            # comment line
            // another comment
            AS3758
            as4760, 4713
            118.200.0.0/20
            104.16.0.0/20
            203.116.1.10:8443#SG_home
            203.116.1.11
            1.1.1.1:443
            192.168.1.5:443
            202.166.10.20,2053,SG
            ip,port,country
        """.trimIndent()

        val parsed = IpFilter.parseCustomTargets(raw, defaultPort = 443)
        assertEquals(listOf(3758, 4760, 4713), parsed.asns)
        // 104.16.0.0/20 is inside Cloudflare official CIDR and must be dropped
        assertEquals(listOf("118.200.0.0/20"), parsed.cidrs)
        assertEquals(
            listOf("203.116.1.10:8443", "203.116.1.11:443", "202.166.10.20:2053"),
            parsed.endpoints.map { it.key }
        )
    }

    @Test
    fun ordersEndpointsByPortRoundRobinWith443First() {
        val ips = listOf("118.200.1.10", "118.200.2.20", "8.8.8.8", "118.200.1.10")
        val ordered = IpFilter.orderByPortRoundRobin(ips, listOf(8443, 443, 2053, 8443, -1))
        assertEquals(
            listOf(
                "118.200.1.10:443",
                "118.200.2.20:443",
                "118.200.1.10:8443",
                "118.200.2.20:8443",
                "118.200.1.10:2053",
                "118.200.2.20:2053"
            ),
            ordered.map { it.key }
        )
    }
}
