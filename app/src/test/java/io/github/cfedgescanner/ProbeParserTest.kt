package io.github.cfedgescanner

import io.github.cfedgescanner.core.MiniJson
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.model.HitResult
import io.github.cfedgescanner.model.PresetCatalog
import io.github.cfedgescanner.net.AsnPrefixClient
import io.github.cfedgescanner.net.EdgeProbeEngine
import io.github.cfedgescanner.net.FeedCandidate
import io.github.cfedgescanner.net.IngestClient
import io.github.cfedgescanner.net.PublicFeedClient
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProbeParserTest {

    @Test
    fun validatesGenericTraceAndBlocksHostRewrite() {
        val goodRaw = """
            HTTP/1.1 200 OK
            Server: cloudflare
            CF-RAY: 8f1234567890abcd-SIN
            Content-Type: text/plain

            fl=123f45
            h=speed.cloudflare.com
            ip=118.200.1.2
            colo=SIN
            http=http/1.1
        """.trimIndent().replace("\n", "\r\n")

        val goodParsed = ProbeParser.parseHttpResponse(goodRaw)!!
        val okRes = ProbeParser.validateGenericTrace(goodParsed, "speed.cloudflare.com")
        assertTrue(okRes.passed)
        assertEquals("SIN", okRes.colo)

        // Host rewrite attack: reverse proxy rewrote Host to another domain
        val rewrittenRaw = goodRaw.replace("h=speed.cloudflare.com", "h=other.proxy.example")
        val rewrittenParsed = ProbeParser.parseHttpResponse(rewrittenRaw)!!
        val badRes = ProbeParser.validateGenericTrace(rewrittenParsed, "speed.cloudflare.com")
        assertFalse(badRes.passed)

        // Missing cf-ray must fail
        val noRayRaw = goodRaw.replace("CF-RAY: 8f1234567890abcd-SIN\r\n", "")
        val noRayParsed = ProbeParser.parseHttpResponse(noRayRaw)!!
        assertFalse(ProbeParser.validateGenericTrace(noRayParsed, "speed.cloudflare.com").passed)
    }

    @Test
    fun validatesCustomHttp302AndHeaderKeyword() {
        val raw = """
            HTTP/1.1 302 Found
            Server: cloudflare
            CF-RAY: 9012abcd3456ef78-HKG
            Location: /login?next=%2Fadmin

        """.trimIndent().replace("\n", "\r\n")

        val parsed = ProbeParser.parseHttpResponse(raw)!!
        val ok = ProbeParser.validateCustomHttp(parsed, expectedStatus = 302, expectedHeaderSubstr = "/login")
        assertTrue(ok.passed)
        assertEquals("HKG", ok.colo)

        val wrongHeader = ProbeParser.validateCustomHttp(parsed, expectedStatus = 302, expectedHeaderSubstr = "/dashboard")
        assertFalse(wrongHeader.passed)

        val wrongStatus = ProbeParser.validateCustomHttp(parsed, expectedStatus = 200, expectedHeaderSubstr = "/login")
        assertFalse(wrongStatus.passed)
    }

    @Test
    fun validatesRfc6455WebSocketAcceptHandshake() {
        // Official RFC 6455 Section 1.3 test vector
        val key = "dGhlIHNhbXBsZSBub25jZQ=="
        val expectedAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        assertEquals(expectedAccept, ProbeParser.computeWebSocketAccept(key))

        val goodWsRaw = """
            HTTP/1.1 101 Switching Protocols
            Upgrade: websocket
            Connection: Upgrade
            Server: cloudflare
            CF-RAY: 99aabbccddeeff00-NRT
            Sec-WebSocket-Accept: $expectedAccept

        """.trimIndent().replace("\n", "\r\n")

        val goodParsed = ProbeParser.parseHttpResponse(goodWsRaw)!!
        assertTrue(ProbeParser.validateWebSocketHandshake(goodParsed, key))

        // Tampered accept key must fail
        val badWsRaw = goodWsRaw.replace(expectedAccept, "invalidAcceptKey==")
        val badParsed = ProbeParser.parseHttpResponse(badWsRaw)!!
        assertFalse(ProbeParser.validateWebSocketHandshake(badParsed, key))
    }

    @Test
    fun parsesIppureJsonAndDetectsSelfExitIncludingChunkedBody() {
        val json = """{"ip":"203.116.88.99","fraudScore":14,"isResidential":true,"isBroadcast":false,"countryCode":"SG","asn":3758,"asOrganization":"SingNet"}"""
        val chunkedRaw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n" +
            "${json.length.toString(16)}\r\n$json\r\n0\r\n\r\n"

        val parsedResp = ProbeParser.parseHttpResponse(chunkedRaw)!!
        val normalInfo = ProbeParser.parseIppureInfo(parsedResp.body, selfPublicIp = "198.51.100.77")
        assertNotNull(normalInfo)
        assertEquals("203.116.88.99", normalInfo!!.exitIp)
        assertEquals(14, normalInfo.fraudScore)
        assertTrue(normalInfo.isResidential)
        assertFalse(normalInfo.isBroadcast)
        assertEquals("SG", normalInfo.realCountry)
        assertEquals(3758, normalInfo.asn)
        assertEquals("SingNet", normalInfo.org)
        assertFalse(normalInfo.isSelfExit)

        // Self-exit detection: exit IP matches device's own public IP
        val selfInfo = ProbeParser.parseIppureInfo(parsedResp.body, selfPublicIp = "203.116.88.99")!!
        assertTrue(selfInfo.isSelfExit)
    }

    @Test
    fun sortsAndFiltersHitsForUploadCorrectlyAndBlocksPort80AndReservedCc() {
        val trueResLowRisk = makeHit("118.200.1.1", 443, tlsMs = 90, fraud = 15, res = true, bcast = false, cc = "SG")
        val trueResHighRisk = makeHit("118.200.1.2", 443, tlsMs = 50, fraud = 75, res = true, bcast = false, cc = "SG")
        val broadcastRes = makeHit("118.200.1.3", 443, tlsMs = 40, fraud = 20, res = true, bcast = true, cc = "HK")
        val datacenterClean = makeHit("118.200.1.4", 443, tlsMs = 30, fraud = 10, res = false, bcast = false, cc = "JP")
        val selfExitFake = makeHit("118.200.1.5", 443, tlsMs = 20, fraud = 5, res = true, bcast = false, cc = "SG", selfExit = true)
        val port80Hit = makeHit("118.200.1.6", 80, tlsMs = 25, fraud = 5, res = true, bcast = false, cc = "SG")

        val all = listOf(selfExitFake, datacenterClean, broadcastRes, trueResHighRisk, trueResLowRisk, port80Hit)

        // Sort order: true residential -> pure IPv4 DC -> broadcast -> selfExit last
        val sorted = ProbeParser.sortHits(all)
        assertEquals(
            listOf(
                "118.200.1.6:80",
                "118.200.1.1:443",
                "118.200.1.2:443",
                "118.200.1.4:443",
                "118.200.1.3:443",
                "118.200.1.5:443"
            ),
            sorted.map { it.endpoint }
        )

        // Upload filter: always excludes port 80, selfExit, and CF official IPs
        val cfHit = makeHit("104.16.10.20", 443, tlsMs = 20, fraud = 0, res = false, bcast = false, cc = "US")
        assertTrue(cfHit.isCfOfficial)
        val withCf = all + cfHit
        val cleanOnly = ProbeParser.filterHitsForUpload(withCf, onlyClean = true, onlyResidential = false)
        assertEquals(listOf("118.200.1.1:443", "118.200.1.4:443", "118.200.1.3:443"), cleanOnly.map { it.endpoint })
        assertTrue(ProbeParser.formatDetailedLine(cfHit).contains("_CF_"))

        val cleanTrueRes = ProbeParser.filterHitsForUpload(all, onlyClean = true, onlyResidential = true)
        assertEquals(listOf("118.200.1.1:443"), cleanTrueRes.map { it.endpoint })

        assertEquals("118.200.1.1:443#cc=SG", ProbeParser.formatExtraTxtLine(trueResLowRisk))
        for (reserved in listOf("XX", "ZZ", "T1", "A1", "A2", "O1")) {
            val h = makeHit("118.200.9.9", 443, tlsMs = 50, fraud = 10, res = true, bcast = false, cc = reserved)
            assertEquals("Reserved cc $reserved must not append #cc=", "118.200.9.9:443", ProbeParser.formatExtraTxtLine(h))
        }
    }

    @Test
    fun ranksTrueResThenIpv4DcThenIpv6DcThenUnknownThenBroadcastThenCfAndEnforcesMaxTls() {
        val trueResV4 = makeHit("203.116.1.1", 443, tlsMs = 220, fraud = 18, res = true, bcast = false, cc = "SG")
        val trueResV6 = makeHit("203.116.1.2", 443, tlsMs = 150, fraud = 0, res = true, bcast = false, cc = "SG", exitIp = "2400:cb00::1")
        val dcV4 = makeHit("45.77.1.1", 443, tlsMs = 180, fraud = 25, res = false, bcast = false, cc = "JP")
        val dcV6FakeZero = makeHit("45.77.1.2", 443, tlsMs = 120, fraud = 0, res = false, bcast = false, cc = "JP", exitIp = "2a09:bac5::99")
        val dcUnknownExit = makeHit("45.77.1.3", 443, tlsMs = 110, fraud = -1, res = false, bcast = false, cc = "", exitIp = "")
        val bcast = makeHit("45.77.1.4", 443, tlsMs = 100, fraud = 10, res = true, bcast = true, cc = "HK")
        val cfOfficial = makeHit("104.16.2.3", 443, tlsMs = 40, fraud = 0, res = false, bcast = false, cc = "US")
        val slowRes = makeHit("203.116.1.9", 443, tlsMs = 1450, fraud = 5, res = true, bcast = false, cc = "SG", wsOk = true)
        val selfExit = makeHit("203.116.1.10", 443, tlsMs = 50, fraud = 0, res = true, bcast = false, cc = "SG", selfExit = true)

        val sorted = ProbeParser.sortHits(
            listOf(selfExit, slowRes, cfOfficial, bcast, dcUnknownExit, dcV6FakeZero, dcV4, trueResV6, trueResV4),
            maxTlsMs = 1200
        )
        assertEquals(
            listOf(
                "203.116.1.1:443", // True res IPv4
                "203.116.1.2:443", // True res IPv6
                "45.77.1.1:443",   // Pure IPv4 direct-exit DC beats IPv6 fake R00
                "45.77.1.2:443",   // IPv6/dual-stack DC
                "45.77.1.3:443",   // Unknown-exit DC (R--)
                "45.77.1.4:443",   // Broadcast residential
                "104.16.2.3:443",  // CF official
                "203.116.1.9:443", // Slow (>1200ms) deprioritized
                "203.116.1.10:443" // Self-exit always last
            ),
            sorted.map { it.endpoint }
        )

        val detailedSlow = ProbeParser.formatDetailedLine(slowRes, maxTlsMs = 1200)
        assertTrue(detailedSlow.contains("_IPv4"))
        assertTrue(detailedSlow.contains("_WS"))
        assertTrue(detailedSlow.contains("_SLOW"))
        assertTrue(ProbeParser.formatDetailedLine(dcV6FakeZero).contains("_IPv6"))
    }

    @Test
    fun reportsExactUploadFilterSkipReasons() {
        val goodV4 = makeHit("45.77.10.1", 443, tlsMs = 150, fraud = 20, res = false, bcast = false, cc = "SG", wsOk = true)
        val goodResV6 = makeHit("45.77.10.2", 443, tlsMs = 200, fraud = 0, res = true, bcast = false, cc = "JP", exitIp = "2606:4700::1")
        val unknownRisk = makeHit("45.77.10.3", 443, tlsMs = 180, fraud = -1, res = false, bcast = false, cc = "", exitIp = "")
        val highRisk = makeHit("45.77.10.4", 443, tlsMs = 160, fraud = 85, res = false, bcast = false, cc = "US")
        val slow = makeHit("45.77.10.5", 443, tlsMs = 1350, fraud = 10, res = true, bcast = false, cc = "SG")
        val cf = makeHit("104.16.10.6", 443, tlsMs = 80, fraud = 0, res = false, bcast = false, cc = "US")
        val self = makeHit("45.77.10.7", 443, tlsMs = 70, fraud = 0, res = true, bcast = false, cc = "SG", selfExit = true)
        val port80 = makeHit("45.77.10.8", 80, tlsMs = 90, fraud = 0, res = true, bcast = false, cc = "SG")

        val stats = ProbeParser.filterHitsWithStats(
            hits = listOf(goodV4, goodResV6, unknownRisk, highRisk, slow, cf, self, port80),
            onlyClean = true,
            onlyResidential = false,
            maxTlsMs = 1200
        )
        assertEquals(8, stats.totalInput)
        assertEquals(listOf("45.77.10.2:443", "45.77.10.1:443"), stats.eligible.map { it.endpoint })
        assertEquals(1, stats.ipv6EligibleCount)
        assertEquals(1, stats.skippedUnknownRisk)
        assertEquals(1, stats.skippedHighRisk)
        assertEquals(1, stats.skippedSlow)
        assertEquals(1, stats.skippedCfOfficial)
        assertEquals(1, stats.skippedSelfExit)
        assertEquals(1, stats.skippedPort80)
        assertEquals(0, stats.skippedNonResidential)

        val resOnly = ProbeParser.filterHitsWithStats(
            hits = listOf(goodV4, goodResV6),
            onlyClean = true,
            onlyResidential = true,
            maxTlsMs = 1200
        )
        assertEquals(listOf("45.77.10.2:443"), resOnly.eligible.map { it.endpoint })
        assertEquals(1, resOnly.skippedNonResidential)
    }

    @Test
    fun retryOnceOnNullIsStrictlyBoundedToTwoAttempts() = runBlocking {
        var calls1 = 0
        val okFirst = EdgeProbeEngine.retryOnceOnNull(delayMs = 0L) {
            calls1++
            "hit"
        }
        assertEquals("hit", okFirst)
        assertEquals(1, calls1)

        var calls2 = 0
        val okSecond = EdgeProbeEngine.retryOnceOnNull(delayMs = 0L) { attempt ->
            calls2++
            if (attempt == 0) null else "recovered"
        }
        assertEquals("recovered", okSecond)
        assertEquals(2, calls2)

        var calls3 = 0
        val stillNull = EdgeProbeEngine.retryOnceOnNull(delayMs = 0L) {
            calls3++
            null
        }
        assertNull(stillNull)
        assertEquals(2, calls3)
    }

    @Test
    fun detectsIpv6AddressesAndNormalizesMaxTlsMs() {
        assertTrue(ProbeParser.isIpv6Address("2400:cb00:2048:1::c629:d7a2"))
        assertTrue(ProbeParser.isIpv6Address("::1"))
        assertTrue(ProbeParser.isIpv6Address("::ffff:192.0.2.1"))
        assertFalse(ProbeParser.isIpv6Address("203.116.88.99"))
        assertFalse(ProbeParser.isIpv6Address(""))
        assertFalse(ProbeParser.isIpv6Address("not:an:ip"))

        assertEquals(1200, ProbeParser.normalizeMaxTlsMs(null))
        assertEquals(200, ProbeParser.normalizeMaxTlsMs(50))
        assertEquals(5000, ProbeParser.normalizeMaxTlsMs(99999))
        assertEquals(950, ProbeParser.normalizeMaxTlsMs(950))

        val cfg = ProbeParser.parseImportConfigJson("""{"maxTlsMs":900}""")
        assertNotNull(cfg)
        assertEquals(900, cfg!!.maxTlsMs)
    }

    @Test
    fun alignsWorkerIngestAndStatusContracts() {
        // Real Worker GET /status payload
        val realStatusJson = """{"ok":true,"queue_count":3,"last_uploaded_at":"2026-12-29T12:31:54.783Z","last_consumed_at":"2026-12-29T12:31:56Z","last_consumed_count":1,"total_ingested":12,"queue_rev":4,"max_queue":2000,"max_batch":500}"""
        val status = IngestClient.parseStatusJson(realStatusJson)
        assertTrue(status.reachable)
        assertEquals(3, status.pendingCount)
        assertEquals(12, status.totalReceived)
        assertTrue(status.lastConsumedAt.isNotBlank())

        // POST /ingest request body strictly uses {"entries":[...]}
        val encoded = IngestClient.encodeIngestPayload(listOf("118.200.1.1:443#cc=SG"))
        assertEquals("""{"entries":["118.200.1.1:443#cc=SG"]}""", encoded)

        // POST /ingest response validation
        val okResp = IngestClient.parseIngestBatchResponse(
            200,
            """{"ok":true,"accepted":2,"added":1,"duplicate":1,"rejected":0,"queue_count":4}"""
        )
        assertTrue(okResp.effectiveOk)
        assertEquals(2, okResp.accepted)
        assertEquals(1, okResp.added)
        assertEquals(1, okResp.duplicate)
        assertEquals(0, okResp.rejected)
        assertEquals("accepted=2, added=1, dup=1, rejected=0", IngestClient.formatBatchSummary(okResp.accepted, okResp.added, okResp.duplicate, okResp.rejected))

        // ok=false must NOT mark uploaded
        val falseResp = IngestClient.parseIngestBatchResponse(
            200,
            """{"ok":false,"accepted":0,"added":0,"duplicate":0,"rejected":0,"error":"queue full"}"""
        )
        assertFalse(falseResp.effectiveOk)

        // all-rejected response: accepted=0 && rejected>0 must NOT mark uploaded
        val allRejectedResp = IngestClient.parseIngestBatchResponse(
            200,
            """{"ok":true,"accepted":0,"added":0,"duplicate":0,"rejected":5,"queue_count":3}"""
        )
        assertFalse(allRejectedResp.effectiveOk)

        // GET /pool-context region-isolated buckets
        val poolContextJson = """{"ok":true,"queue_count":0,"pool_count":151,"pool_ips":["8.222.70.238"],"pool_cidrs":["8.222.70.0/24","209.9.201.0/24"],"pool_cidrs_by_region":{"SG":["8.222.70.0/24"],"HK":["209.9.201.0/24"]}}"""
        val ctx = IngestClient.parseStatusJson(poolContextJson)
        assertEquals(151, ctx.poolCount)
        assertEquals(listOf("8.222.70.0/24"), ctx.poolCidrsByRegion["SG"])
        assertEquals(listOf("209.9.201.0/24"), ctx.poolCidrsByRegion["HK"])
        assertFalse(ctx.poolCidrsByRegion["SG"]!!.contains("209.9.201.0/24"))
    }

    @Test
    fun blocksCrlfInjectionAndUnsafeUrisAndDeepJsonAndNegativeChunk() {
        val validJson = """{"workerUrl":"https://ingest.example.com/","token":"secret_test_123","sniHost":"edge.example.com","probePath":"/health","expectStatus":302}"""
        val cfg = ProbeParser.parseImportConfigJson(validJson)
        assertNotNull(cfg)
        assertEquals("https://ingest.example.com", cfg!!.workerUrl)
        assertEquals("secret_test_123", cfg.token)
        assertEquals("edge.example.com", cfg.sniHost)
        assertEquals("/health", cfg.probePath)
        assertEquals(302, cfg.expectStatus)

        // Strict HTTPS URI checks: reject http, userInfo, query, fragment
        assertNull(ProbeParser.parseImportConfigJson("""{"workerUrl":"http://insecure.example.com","token":"abc"}"""))
        assertNull(ProbeParser.parseImportConfigJson("""{"workerUrl":"https://user:pass@ingest.example.com","token":"abc"}"""))
        assertNull(ProbeParser.parseImportConfigJson("""{"workerUrl":"https://ingest.example.com?x=1","token":"abc"}"""))
        assertNull(ProbeParser.parseImportConfigJson("""{"workerUrl":"https://ingest.example.com#frag","token":"abc"}"""))

        // CRLF / control char / separator injection guards
        assertFalse(ProbeParser.isSafeSniHost("edge.example.com\r\nX-Injected: 1"))
        assertFalse(ProbeParser.isSafeSniHost("edge.example.com/path"))
        assertFalse(ProbeParser.isSafeSniHost("user@edge.example.com"))
        assertFalse(ProbeParser.isSafeSniHost("edge.example.com:443"))
        assertFalse(ProbeParser.isSafeProbePath("/admin HTTP/1.1\r\nHost: evil"))
        assertFalse(ProbeParser.isSafeBearerToken("tok\r\nX-Evil: 1"))
        assertFalse(ProbeParser.isSafeBearerToken("tok with space"))
        assertNull(ProbeParser.parseImportConfigJson("""{"workerUrl":"https://ingest.example.com","token":"abc\r\ndef"}"""))
        assertNull(ProbeParser.parseImportConfigJson("""{"sniHost":"bad:443"}"""))

        // Negative chunk size must safely fall back to raw
        val negChunk = "-5\r\nhello\r\n0\r\n\r\n"
        assertEquals(negChunk, ProbeParser.decodeChunkedBody(negChunk))

        // MiniJson nesting depth > 32 must fail safely
        val deepJson = "[".repeat(40) + "]".repeat(40)
        assertNull(MiniJson.parseArray(deepJson))

        val ripeJson = """{"data":{"prefixes":[{"prefix":"118.200.0.0/16"},{"prefix":"2001:db8::/32"},{"prefix":"104.16.0.0/13"}]}}"""
        assertEquals(listOf("118.200.0.0/16"), AsnPrefixClient.parseRipeStatPrefixes(ripeJson))
    }

    @Test
    fun parsesMultiplePublicFeedFormats() {
        val sample = """
            # comment
            45.77.33.228
            45.192.203.14:8443:JP
            219.76.13.166#HK香港
            3.0.50.69:443#SG1 [tag]
            165.227.26.242:2087#CM | 美国 US | 165.227.26.242:2087
            23.236.77.172:80:US
        """.trimIndent()
        val parsed = PublicFeedClient.parseFeedLines(sample, defaultCc = "ANY")
        assertEquals(5, parsed.size)
        assertEquals("45.77.33.228:443:ANY", "${parsed[0].ip}:${parsed[0].port}:${parsed[0].cc}")
        assertEquals("45.192.203.14:8443:JP", "${parsed[1].ip}:${parsed[1].port}:${parsed[1].cc}")
        assertEquals("219.76.13.166:443:HK", "${parsed[2].ip}:${parsed[2].port}:${parsed[2].cc}")
        assertEquals("3.0.50.69:443:SG", "${parsed[3].ip}:${parsed[3].port}:${parsed[3].cc}")
        assertEquals("165.227.26.242:2087:US", "${parsed[4].ip}:${parsed[4].port}:${parsed[4].cc}")
    }

    @Test
    fun parsesProxyCheckScoringForIpv6AndPreventsFakeZero() {
        val sampleJson = """
            {
              "status": "ok",
              "2a0e:97c0:3f4:1::20f": {"asn":"AS205548","provider":"ZOUTER LIMITED","organisation":"Zouter Tokyo","isocode":"JP","proxy":"no","type":"Business","risk":0},
              "2001:db8::99": {"asn":"AS3758","provider":"SingNet","organisation":"SingNet Broadband","isocode":"SG","proxy":"no","type":"ISP","risk":0},
              "50.114.55.138": {"asn":"AS61112","provider":"AKILE LTD","organisation":"Nearoute","isocode":"SG","proxy":"yes","type":"VPN","risk":40}
            }
        """.trimIndent()
        val parsed = ProbeParser.parseProxyCheckMap(sampleJson)
        assertNotNull(parsed)

        // Non-residential IPv6 exit with risk=0 gets floored to 18 (prevents fake R00)
        val v6Dc = ProbeParser.computeProxyCheckScoring(
            exitIp = "2a0e:97c0:3f4:1::20f",
            ingressIp = "14.137.230.188",
            exitInfo = parsed!!["2a0e:97c0:3f4:1::20f"],
            ingressInfo = null,
            existingIsResidential = false,
            existingCountry = "",
            existingAsn = 0,
            existingOrg = ""
        )!!
        assertEquals(18, v6Dc.fraudScore)
        assertFalse(v6Dc.isResidential)
        assertEquals("JP", v6Dc.countryCode)
        assertEquals(205548, v6Dc.asn)

        // Residential ISP IPv6 exit inferred from type=ISP + SingNet
        val v6Res = ProbeParser.computeProxyCheckScoring(
            exitIp = "2001:db8::99",
            ingressIp = "118.200.1.2",
            exitInfo = parsed["2001:db8::99"],
            ingressInfo = null,
            existingIsResidential = false,
            existingCountry = "SG",
            existingAsn = 3758,
            existingOrg = "SingNet"
        )!!
        assertTrue(v6Res.isResidential)
        assertEquals(0, v6Res.fraudScore)

        // Proxy=yes VPN penalty + ingress penalty
        val vpnHit = ProbeParser.computeProxyCheckScoring(
            exitIp = "2a0e:97c0:3f4:1::20f",
            ingressIp = "50.114.55.138",
            exitInfo = parsed["2a0e:97c0:3f4:1::20f"],
            ingressInfo = parsed["50.114.55.138"],
            existingIsResidential = false,
            existingCountry = "JP",
            existingAsn = 205548,
            existingOrg = "Zouter"
        )!!
        assertEquals(28, vpnHit.fraudScore) // 18 floor + 10 ingress proxy penalty

        // Personal seed CIDR parsing
        val seeds = ProbeParser.parsePersonalSeedCidrs("SG:1.2.3.0/24,4.5.6.0/24;HK:7.8.9.0/24")
        assertEquals(listOf("1.2.3.0/24", "4.5.6.0/24"), seeds["SG"])
        assertEquals(listOf("7.8.9.0/24"), seeds["HK"])
    }

    @Test
    fun expandsIpv6PrefixesAndParsesProxyCheckKeyImport() {
        assertEquals("v6p64:2a0e:97c0:07d4:3643", ProbeParser.ipv6PrefixKey("2a0e:97c0:7d4:3643:ec85:7b27:6bff:2a54", 4))
        assertEquals("v6p48:2a0e:97c0:07d4", ProbeParser.ipv6PrefixKey("2a0e:97c0:7d4:5f0a::1", 3))
        assertEquals("v6p64:2400:6180:0000:00d2", ProbeParser.ipv6PrefixKey("2400:6180:0:d2::2:db9a", 4))
        assertEquals("v6p64:0000:0000:0000:0000", ProbeParser.ipv6PrefixKey("::1", 4))
        assertNull(ProbeParser.expandIpv6Hextets("2a0e:::1"))
        assertNull(ProbeParser.expandIpv6Hextets("not-an-ip"))
        assertEquals("50.114.55", ProbeParser.ipv4Slash24Key("50.114.55.169"))

        val imp = ProbeParser.parseImportConfigJson("""{"proxyCheckKey":"demo-key-123","onlyCleanUpload":true}""")
        assertNotNull(imp)
        assertEquals("demo-key-123", imp!!.proxyCheckKey)
        assertEquals(true, imp.onlyCleanUpload)
        assertNull(ProbeParser.parseImportConfigJson("""{"proxyCheckKey":"bad key\r\n"}"""))
    }

    @Test
    fun filtersCfShieldAndInPoolIpsWhileAcceptingScoredIpv6() {
        val cleanV6 = makeHit("45.77.20.1", 443, tlsMs = 200, fraud = 18, res = false, bcast = false, cc = "SG", exitIp = "2a0e:97c0::1")
        val cfBlocked = makeHit("45.77.20.2", 443, tlsMs = 180, fraud = 10, res = true, bcast = false, cc = "SG", cfShieldBlocked = true)
        val alreadyPooled = makeHit("45.77.20.3", 443, tlsMs = 150, fraud = 10, res = true, bcast = false, cc = "SG")
        val res = ProbeParser.filterHitsWithStats(
            hits = listOf(cleanV6, cfBlocked, alreadyPooled),
            onlyClean = true,
            onlyResidential = false,
            maxTlsMs = 1200,
            inPoolIps = setOf("45.77.20.3")
        )
        assertEquals(listOf("45.77.20.1:443"), res.eligible.map { it.endpoint })
        assertEquals(1, res.ipv6EligibleCount)
        assertEquals(1, res.skippedCfShield)
        assertEquals(1, res.skippedInPool)
    }

    @Test
    fun enforcesStrictR30DefaultAndRegionExitMatchAndJsonImport() {
        assertEquals(30, ProbeParser.DEFAULT_MAX_UPLOAD_RISK)
        assertEquals(30, ProbeParser.normalizeMaxUploadRisk(null))
        assertEquals(0, ProbeParser.normalizeMaxUploadRisk(-5))
        assertEquals(100, ProbeParser.normalizeMaxUploadRisk(250))

        val r20 = makeHit("45.77.30.1", 443, tlsMs = 150, fraud = 20, res = false, bcast = false, cc = "SG")
        val r30 = makeHit("45.77.30.2", 443, tlsMs = 160, fraud = 30, res = false, bcast = false, cc = "SG")
        val r33 = makeHit("45.77.30.3", 443, tlsMs = 170, fraud = 33, res = false, bcast = false, cc = "SG")

        val defRes = ProbeParser.filterHitsWithStats(
            hits = listOf(r20, r30, r33),
            onlyClean = true,
            onlyResidential = false,
            maxTlsMs = 1200
        )
        assertEquals(listOf("45.77.30.1:443", "45.77.30.2:443"), defRes.eligible.map { it.endpoint })
        assertEquals(1, defRes.skippedHighRisk)

        val strict20 = ProbeParser.filterHitsWithStats(
            hits = listOf(r20, r30, r33),
            onlyClean = true,
            onlyResidential = false,
            maxTlsMs = 1200,
            maxCleanRisk = 20
        )
        assertEquals(listOf("45.77.30.1:443"), strict20.eligible.map { it.endpoint })
        assertEquals(2, strict20.skippedHighRisk)

        // Region exit country filter
        assertFalse(ProbeParser.isTargetRegionExitMatch("MY", setOf("SG")))
        assertFalse(ProbeParser.isTargetRegionExitMatch("US", setOf("SG")))
        assertTrue(ProbeParser.isTargetRegionExitMatch("sg", setOf("SG")))
        assertTrue(ProbeParser.isTargetRegionExitMatch("US", emptySet()))
        assertTrue(ProbeParser.isTargetRegionExitMatch("", setOf("SG")))

        val imp = ProbeParser.parseImportConfigJson("""{"maxUploadRisk":20,"strictRegionMatch":true}""")
        assertNotNull(imp)
        assertEquals(20, imp!!.maxUploadRisk)
        assertEquals(true, imp.strictRegionMatch)
    }

    @Test
    fun parsesHoooouJsonFeedsAndInterleavesGlobalCountriesAndRelaxesFarTls() {
        val trJson = """{"country":"TR","results":[{"proxyip":"201.50.115.20"},{"proxyip":"178.157.15.73:8443"},{"proxyip":"1.2.3.4:80"}]}"""
        val trParsed = PublicFeedClient.parseFeedLines(trJson, defaultCc = "TR")
        assertEquals(2, trParsed.size)
        assertEquals("201.50.115.20:443:TR", "${trParsed[0].ip}:${trParsed[0].port}:${trParsed[0].cc}")
        assertEquals("178.157.15.73:8443:TR", "${trParsed[1].ip}:${trParsed[1].port}:${trParsed[1].cc}")

        val resJson = """{"results":[{"proxyip":"123.51.23.113","country":"AU"},{"proxyip":"175.45.177.1","country":"KP"}]}"""
        val resParsed = PublicFeedClient.parseFeedLines(resJson)
        assertEquals(1, resParsed.size)
        assertEquals("AU", resParsed[0].cc)

        val skewed = (1..20).map { FeedCandidate("23.1.1.$it", 443, "US") } +
            listOf(
                FeedCandidate("64.81.73.1", 443, "PH"),
                FeedCandidate("213.155.119.1", 443, "TR"),
                FeedCandidate("219.76.13.1", 443, "HK"),
                FeedCandidate("175.45.177.1", 443, "KP")
            )
        val interleaved = PublicFeedClient.interleaveByCountry(skewed)
        assertEquals(listOf("HK", "PH", "TR", "US"), interleaved.take(4).map { it.cc })
        assertTrue(interleaved.none { it.cc == "KP" })

        assertTrue(PresetCatalog.findById(PresetCatalog.REGION_PH).countryCodes.contains("PH"))
        assertTrue(PresetCatalog.findById(PresetCatalog.REGION_TR).countryCodes.contains("TR"))
        assertTrue(PresetCatalog.findById(PresetCatalog.REGION_GLOBAL).isGlobalMix)
        assertEquals(1800, ProbeParser.effectiveMaxTlsMsForRegion(1200, "TR"))
        assertEquals(1800, ProbeParser.effectiveMaxTlsMsForRegion(1200, "EU"))
        assertEquals(1800, ProbeParser.effectiveMaxTlsMsForRegion(1200, "GLOBAL"))
        assertEquals(1200, ProbeParser.effectiveMaxTlsMsForRegion(1200, "SG"))
        assertEquals(900, ProbeParser.effectiveMaxTlsMsForRegion(900, "TR"))
    }

    @Test
    fun supportsVietnamPresetMultiRegionSelectionAndFarTls() {
        val vn = PresetCatalog.findById(PresetCatalog.REGION_VN)
        assertEquals(setOf("VN"), vn.countryCodes)
        assertTrue(vn.idcAsns.containsAll(listOf(152992, 150895, 45896)))
        assertTrue(vn.residentialAsns.containsAll(listOf(18403, 45899, 7552)))
        assertEquals(3, vn.seedCidrs.size)

        // Multi-select canonical ordering, label formatting, and exclusive GLOBAL/CUSTOM behavior
        assertEquals(listOf("SG", "JP", "VN"), PresetCatalog.parseSelectedRegionIds("VN,SG,JP"))
        assertEquals("SG,JP,VN", PresetCatalog.serializeRegionIds(listOf("VN", "SG", "JP")))
        assertEquals("SG+JP+VN", PresetCatalog.formatRegionLabel("VN,SG,JP"))
        assertEquals(listOf("GLOBAL"), PresetCatalog.parseSelectedRegionIds("SG,GLOBAL,VN"))
        assertEquals(listOf("CUSTOM"), PresetCatalog.parseSelectedRegionIds("SG,CUSTOM"))
        assertEquals(listOf("SG"), PresetCatalog.parseSelectedRegionIds(""))

        val composite = PresetCatalog.resolveCompositePreset("VN,SG,JP")
        assertEquals(setOf("SG", "JP", "VN"), composite.countryCodes)
        assertFalse(composite.isGlobalMix)
        // First 3 IDC ASNs come round-robin from SG, JP, VN (no single region dominates)
        assertEquals(PresetCatalog.findById("SG").idcAsns.first(), composite.idcAsns[0])
        assertEquals(PresetCatalog.findById("JP").idcAsns.first(), composite.idcAsns[1])
        assertEquals(PresetCatalog.findById("VN").idcAsns.first(), composite.idcAsns[2])
        assertEquals(composite.idcAsns.size, composite.idcAsns.toSet().size)

        // Effective TLS timeout relaxes when any selected region is far intercontinental
        assertEquals(1800, ProbeParser.effectiveMaxTlsMsForRegion(1200, "SG,TR"))
        assertEquals(1200, ProbeParser.effectiveMaxTlsMsForRegion(1200, "SG,VN"))
        assertEquals(1000, ProbeParser.effectiveMaxTlsMsForRegion(1000, "SG,TR"))
    }

    private fun makeHit(
        ip: String,
        port: Int,
        tlsMs: Int,
        fraud: Int,
        res: Boolean,
        bcast: Boolean,
        cc: String,
        selfExit: Boolean = false,
        exitIp: String = ip,
        wsOk: Boolean = false,
        cfShieldBlocked: Boolean = false
    ) = HitResult(
        ip = ip,
        port = port,
        colo = "SIN",
        tlsMs = tlsMs,
        exitIp = exitIp,
        fraudScore = fraud,
        isResidential = res,
        isBroadcast = bcast,
        realCountry = cc,
        asn = 3758,
        org = "TestISP",
        isSelfExit = selfExit,
        wsOk = wsOk,
        cfShieldBlocked = cfShieldBlocked
    )
}
