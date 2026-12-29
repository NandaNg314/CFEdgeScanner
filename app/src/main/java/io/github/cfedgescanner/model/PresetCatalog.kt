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
    val isCustom: Boolean = false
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
    const val REGION_EU = "EU"
    const val REGION_CUSTOM = "CUSTOM"

    val DEFAULT_NORMAL_PORTS: List<Int> = listOf(443, 8443, 2053, 2083)
    val OPTIONAL_NORMAL_PORTS: List<Int> = listOf(8443, 2053, 2083)

    val presets: List<RegionPreset> = listOf(
        RegionPreset(
            id = REGION_SG,
            code = "SG",
            idcAsns = listOf(61112, 149440, 38136, 59253, 212336, 215859, 209554, 138997, 7473),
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
            id = REGION_CUSTOM,
            code = "CUSTOM",
            idcAsns = emptyList(),
            residentialAsns = emptyList(),
            isCustom = true
        )
    )

    fun findById(id: String): RegionPreset =
        presets.firstOrNull { it.id.equals(id, ignoreCase = true) } ?: presets.first()
}
