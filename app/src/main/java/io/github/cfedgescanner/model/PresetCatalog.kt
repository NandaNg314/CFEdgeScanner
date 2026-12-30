package io.github.cfedgescanner.model

/**
 * Built-in regional candidate presets combining high-density IDC/VPS ASNs,
 * residential ISP ASNs (for exploration), target ISO country codes for public
 * feed filtering, and curated active /24 seed blocks.
 * 内置地区预设：融合高密度精品机房 ASN、少量家宽探索 ASN、公开源国码映射与活跃 /24 种子段。
 */
data class RegionPreset(
    val id: String,
    val code: String,
    val idcAsns: List<Int>,
    val residentialAsns: List<Int>,
    val countryCodes: Set<String> = emptySet(),
    val seedCidrs: List<String> = emptyList(),
    val isCustom: Boolean = false,
    val isGlobalMix: Boolean = false
) {
    val asns: List<Int>
        get() = (idcAsns + residentialAsns).distinct()
}

object PresetCatalog {
    const val REGION_SG = "SG"
    const val REGION_HK = "HK"
    const val REGION_JP = "JP"
    const val REGION_US = "US"
    const val REGION_KR = "KR"
    const val REGION_TW = "TW"
    const val REGION_PH = "PH"
    const val REGION_VN = "VN"
    const val REGION_TR = "TR"
    const val REGION_EU = "EU"
    const val REGION_GLOBAL = "GLOBAL"
    const val REGION_CUSTOM = "CUSTOM"

    val EXCLUSIVE_REGIONS: Set<String> = setOf(REGION_GLOBAL, REGION_CUSTOM)

    val DEFAULT_NORMAL_PORTS: List<Int> = listOf(443, 8443, 2053, 2083)
    val OPTIONAL_NORMAL_PORTS: List<Int> = listOf(8443, 2053, 2083)

    val presets: List<RegionPreset> = listOf(
        RegionPreset(
            id = REGION_SG,
            code = "SG",
            idcAsns = listOf(61112, 212336, 38136, 59253, 215859, 135598, 63473, 138997, 7473),
            residentialAsns = listOf(3758, 4657, 55430, 4773, 17547, 9506, 18106),
            countryCodes = setOf("SG"),
            seedCidrs = listOf("8.219.185.0/24", "45.77.33.0/24", "43.134.62.0/24", "5.223.93.0/24")
        ),
        RegionPreset(
            id = REGION_HK,
            code = "HK",
            idcAsns = listOf(61112, 149440, 209554, 55933, 979, 212336, 38136, 401443),
            residentialAsns = listOf(4760, 9269, 9304, 4515),
            countryCodes = setOf("HK"),
            seedCidrs = listOf("42.200.230.0/24", "42.200.173.0/24", "219.76.13.0/24", "119.236.162.0/24")
        ),
        RegionPreset(
            id = REGION_JP,
            code = "JP",
            idcAsns = listOf(205548, 61112, 212336, 3258, 9370, 51847, 38136),
            residentialAsns = listOf(2527, 17511, 4713, 17676, 2516),
            countryCodes = setOf("JP"),
            seedCidrs = listOf("45.192.203.0/24", "61.124.15.0/24")
        ),
        RegionPreset(
            id = REGION_US,
            code = "US",
            idcAsns = listOf(906, 1054, 25820, 149440, 401443, 979, 205548),
            residentialAsns = listOf(7018, 7922, 22773, 20115, 701),
            countryCodes = setOf("US"),
            seedCidrs = listOf("23.236.77.0/24", "143.203.80.0/24", "186.241.105.0/24")
        ),
        RegionPreset(
            id = REGION_KR,
            code = "KR",
            idcAsns = listOf(979, 3258, 61112, 149440),
            residentialAsns = listOf(4766, 9318, 3786),
            countryCodes = setOf("KR"),
            seedCidrs = listOf("136.0.246.0/24")
        ),
        RegionPreset(
            id = REGION_TW,
            code = "TW",
            idcAsns = listOf(61112, 38136, 212336, 142433, 54801),
            residentialAsns = listOf(3462, 9924, 4780),
            countryCodes = setOf("TW"),
            seedCidrs = listOf("165.154.194.0/24")
        ),
        RegionPreset(
            id = REGION_PH,
            code = "PH",
            idcAsns = listOf(50118, 10139, 136443, 55820, 132199, 63949),
            residentialAsns = listOf(9299, 4775, 17639, 23944),
            countryCodes = setOf("PH"),
            seedCidrs = listOf("64.81.73.0/24")
        ),
        RegionPreset(
            id = REGION_VN,
            code = "VN",
            idcAsns = listOf(152992, 150895, 45896, 131429),
            residentialAsns = listOf(18403, 45899, 7552, 24086),
            countryCodes = setOf("VN"),
            seedCidrs = listOf("160.187.1.0/24", "103.197.185.0/24", "160.30.50.0/24")
        ),
        RegionPreset(
            id = REGION_TR,
            code = "TR",
            idcAsns = listOf(8685, 42926, 43260, 51559, 197328, 201094),
            residentialAsns = listOf(34984, 9121, 15924, 12735, 16135),
            countryCodes = setOf("TR"),
            seedCidrs = listOf("213.155.119.0/24", "84.51.54.0/24", "178.157.15.0/24")
        ),
        RegionPreset(
            id = REGION_EU,
            code = "EU",
            idcAsns = listOf(205548, 149440, 61112, 51167, 24940, 16276),
            residentialAsns = listOf(3320, 1136, 5089, 12322),
            countryCodes = setOf(
                "DE", "NL", "GB", "FR", "CH", "AT", "SE", "FI", "NO", "DK",
                "PL", "IT", "ES", "IE", "BE", "CZ", "RO", "LV", "LT", "EE"
            )
        ),
        RegionPreset(
            id = REGION_GLOBAL,
            code = "GLOBAL",
            idcAsns = listOf(50118, 8685, 42926, 205548, 61112, 212336, 38136, 135598, 54801, 51167),
            residentialAsns = listOf(4760, 2527, 3462, 9318, 34984, 9299, 7552, 28573, 1221, 6327),
            countryCodes = emptySet(),
            seedCidrs = listOf("64.81.73.0/24", "213.155.119.0/24", "84.51.54.0/24"),
            isGlobalMix = true
        ),
        RegionPreset(
            id = REGION_CUSTOM,
            code = "CUSTOM",
            idcAsns = emptyList(),
            residentialAsns = emptyList(),
            isCustom = true
        )
    )

    fun findById(id: String): RegionPreset =
        presets.firstOrNull { it.id.equals(id, ignoreCase = true) } ?: presets.first()

    /**
     * Parses a persisted single or comma/plus-delimited multi-region selection into canonical order.
     * GLOBAL and CUSTOM are mutually exclusive with standard regions.
     */
    fun parseSelectedRegionIds(raw: String?): List<String> {
        val tokens = raw.orEmpty()
            .split(',', '+', ' ')
            .map { it.trim().uppercase() }
            .filter { it.isNotEmpty() }
            .toSet()
        if (REGION_CUSTOM in tokens) return listOf(REGION_CUSTOM)
        if (REGION_GLOBAL in tokens) return listOf(REGION_GLOBAL)
        val ordered = presets
            .map { it.id }
            .filter { it !in EXCLUSIVE_REGIONS && it in tokens }
        return if (ordered.isNotEmpty()) ordered else listOf(REGION_SG)
    }

    fun serializeRegionIds(ids: Collection<String>): String =
        parseSelectedRegionIds(ids.joinToString(",")).joinToString(",")

    fun formatRegionLabel(raw: String?): String =
        parseSelectedRegionIds(raw).joinToString("+")

    private fun <T> interleaveLists(buckets: List<List<T>>): List<T> {
        val out = LinkedHashSet<T>()
        var idx = 0
        var progressed = true
        while (progressed) {
            progressed = false
            for (b in buckets) {
                if (idx < b.size) {
                    progressed = true
                    out.add(b[idx])
                }
            }
            idx++
        }
        return out.toList()
    }

    /**
     * Builds either a single RegionPreset or a round-robin interleaved composite preset
     * when multiple standard regions are selected simultaneously.
     */
    fun resolveCompositePreset(raw: String?): RegionPreset {
        val ids = parseSelectedRegionIds(raw)
        if (ids.size == 1) return findById(ids.first())
        val selected = ids.map { findById(it) }
        return RegionPreset(
            id = ids.joinToString(","),
            code = ids.joinToString("+"),
            idcAsns = interleaveLists(selected.map { it.idcAsns }),
            residentialAsns = interleaveLists(selected.map { it.residentialAsns }),
            countryCodes = selected.flatMapTo(LinkedHashSet()) { it.countryCodes },
            seedCidrs = interleaveLists(selected.map { it.seedCidrs }),
            isCustom = false,
            isGlobalMix = false
        )
    }
}
