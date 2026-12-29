package io.github.cfedgescanner.model

/**
 * Built-in regional ISP/ASN preset definitions.
 * 内置地区家宽/ISP ASN 预设目录。
 */
data class RegionPreset(
    val id: String,
    val code: String,
    val asns: List<Int>,
    val isCustom: Boolean = false
)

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
            asns = listOf(3758, 4657, 55430, 4773, 17547, 9506, 18106)
        ),
        RegionPreset(
            id = REGION_HK,
            code = "HK",
            asns = listOf(4760, 9269, 9304, 4515)
        ),
        RegionPreset(
            id = REGION_JP,
            code = "JP",
            asns = listOf(4713, 17676, 2516, 17511, 2527)
        ),
        RegionPreset(
            id = REGION_US,
            code = "US",
            asns = listOf(7018, 7922, 22773, 20115, 701)
        ),
        RegionPreset(
            id = REGION_KR,
            code = "KR",
            asns = listOf(4766, 9318, 3786)
        ),
        RegionPreset(
            id = REGION_TW,
            code = "TW",
            asns = listOf(3462, 9924, 4780)
        ),
        RegionPreset(
            id = REGION_EU,
            code = "EU",
            asns = listOf(3320, 1136, 5089, 12322)
        ),
        RegionPreset(
            id = REGION_CUSTOM,
            code = "CUSTOM",
            asns = emptyList(),
            isCustom = true
        )
    )

    fun findById(id: String): RegionPreset =
        presets.firstOrNull { it.id.equals(id, ignoreCase = true) } ?: presets.first()
}
