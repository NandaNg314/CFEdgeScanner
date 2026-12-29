import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

fun loadOptionalProperties(file: java.io.File): Properties {
    val props = Properties()
    if (file.isFile) {
        FileInputStream(file).use { props.load(it) }
    }
    return props
}

fun escapeBuildConfigString(value: String): String {
    val escaped = value
        .replace("\\", "\\\\")
        .replace("\"", "\\\"")
        .replace("\n", "\\n")
        .replace("\r", "")
    return "\"$escaped\""
}

val personalProps = loadOptionalProperties(rootProject.file("local.personal.properties"))
val signingProps = loadOptionalProperties(rootProject.file("signing/signing.properties"))
val releaseStoreFilePath = signingProps.getProperty("storeFile")?.trim().orEmpty()
val releaseStoreFile = if (releaseStoreFilePath.isNotEmpty()) {
    rootProject.file(releaseStoreFilePath)
} else {
    null
}
val hasReleaseSigning = releaseStoreFile != null &&
    releaseStoreFile.isFile &&
    !signingProps.getProperty("storePassword").isNullOrBlank() &&
    !signingProps.getProperty("keyAlias").isNullOrBlank() &&
    !signingProps.getProperty("keyPassword").isNullOrBlank()

android {
    namespace = "io.github.cfedgescanner"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.cfedgescanner"
        minSdk = 26
        targetSdk = 35
        versionCode = 6
        versionName = "1.3.2"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    androidResources {
        localeFilters += listOf("en", "zh-rCN")
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = releaseStoreFile
                storePassword = signingProps.getProperty("storePassword")
                keyAlias = signingProps.getProperty("keyAlias")
                keyPassword = signingProps.getProperty("keyPassword")
                enableV1Signing = true
                enableV2Signing = true
            }
        }
    }

    flavorDimensions += "edition"
    productFlavors {
        create("oss") {
            dimension = "edition"
            applicationId = "io.github.cfedgescanner"
            resValue("string", "app_name", "CFEdgeScanner")
            buildConfigField("String", "DEFAULT_PROBE_MODE", "\"GENERIC_TRACE\"")
            buildConfigField("String", "DEFAULT_SNI_HOST", "\"speed.cloudflare.com\"")
            buildConfigField("String", "DEFAULT_PROBE_PATH", "\"/cdn-cgi/trace\"")
            buildConfigField("int", "DEFAULT_EXPECT_STATUS", "200")
            buildConfigField("String", "DEFAULT_EXPECT_HEADER", "\"\"")
            buildConfigField("String", "DEFAULT_WORKER_URL", "\"\"")
            buildConfigField("boolean", "DEFAULT_AUTO_UPLOAD", "false")
            buildConfigField("boolean", "DEFAULT_CF_SHIELD", "false")
            buildConfigField("String", "PERSONAL_SEED_CIDRS", "\"\"")
            buildConfigField("boolean", "IS_PERSONAL_EDITION", "false")
        }

        create("personal") {
            dimension = "edition"
            applicationIdSuffix = ".personal"
            resValue("string", "app_name", "CFEdgeScanner Personal")

            val sniHost = personalProps.getProperty("personal.sniHost")?.trim().orEmpty()
            val probePath = personalProps.getProperty("personal.probePath")?.trim()
                ?.ifEmpty { "/cdn-cgi/trace" } ?: "/cdn-cgi/trace"
            val expectStatus = personalProps.getProperty("personal.expectStatus")?.trim()
                ?.toIntOrNull() ?: 200
            val expectHeader = personalProps.getProperty("personal.expectHeader")?.trim().orEmpty()
            val workerUrl = personalProps.getProperty("personal.workerUrl")?.trim().orEmpty()
            val autoUploadDefault = personalProps.getProperty("personal.autoUploadDefault")?.trim()
                ?.equals("false", ignoreCase = true)?.not() ?: true
            val enableCfShieldDefault = personalProps.getProperty("personal.enableCfShield")?.trim()
                ?.equals("false", ignoreCase = true)?.not() ?: true
            val seedCidrs = personalProps.getProperty("personal.seedCidrs")?.trim().orEmpty()

            buildConfigField("String", "DEFAULT_PROBE_MODE", "\"CUSTOM_HTTP\"")
            buildConfigField("String", "DEFAULT_SNI_HOST", escapeBuildConfigString(sniHost))
            buildConfigField("String", "DEFAULT_PROBE_PATH", escapeBuildConfigString(probePath))
            buildConfigField("int", "DEFAULT_EXPECT_STATUS", "$expectStatus")
            buildConfigField("String", "DEFAULT_EXPECT_HEADER", escapeBuildConfigString(expectHeader))
            buildConfigField("String", "DEFAULT_WORKER_URL", escapeBuildConfigString(workerUrl))
            buildConfigField("boolean", "DEFAULT_AUTO_UPLOAD", "$autoUploadDefault")
            buildConfigField("boolean", "DEFAULT_CF_SHIELD", "$enableCfShieldDefault")
            buildConfigField("String", "PERSONAL_SEED_CIDRS", escapeBuildConfigString(seedCidrs))
            buildConfigField("boolean", "IS_PERSONAL_EDITION", "true")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        viewBinding = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "META-INF/DEPENDENCIES",
                "META-INF/*.kotlin_module",
                "DebugProbesKt.bin"
            )
        }
    }
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.1")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.security:security-crypto:1.1.0-beta01")

    testImplementation("junit:junit:4.13.2")
}
