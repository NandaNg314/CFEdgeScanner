package io.github.cfedgescanner

import io.github.cfedgescanner.core.MiniJson
import io.github.cfedgescanner.core.ProbeParser
import io.github.cfedgescanner.model.HitResult
import io.github.cfedgescanner.net.AsnPrefixClient
import io.github.cfedgescanner.net.IngestClient
import io.github.cfedgescanner.net.PublicFeedClient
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

        // Sort order: true residential -> datacenter direct -> broadcast -> selfExit last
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

        // accepted=0 && rejected>0 must NOT mark uploaded
        val allRejectedResp = IngestClient.parseIngestBatchResponse(
            200,
            """{"ok":true,"accepted":0,"added":0,"duplicate":0,"rejected":5,"queue_count":3}"""
        )
        assertFalse(allRejectedResp.effectiveOk)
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

    private fun makeHit(
        ip: String,
        port: Int,
        tlsMs: Int,
        fraud: Int,
        res: Boolean,
        bcast: Boolean,
        cc: String,
        selfExit: Boolean = false
    ) = HitResult(
        ip = ip,
        port = port,
        colo = "SIN",
        tlsMs = tlsMs,
        exitIp = ip,
        fraudScore = fraud,
        isResidential = res,
        isBroadcast = bcast,
        realCountry = cc,
        asn = 3758,
        org = "TestISP",
        isSelfExit = selfExit,
        wsOk = false
    )
}
