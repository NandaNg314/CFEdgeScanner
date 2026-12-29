# Keep Android components referenced in AndroidManifest.xml
-keep class io.github.cfedgescanner.service.ScanForegroundService { *; }
-keep class io.github.cfedgescanner.ui.MainActivity { *; }
-keep class io.github.cfedgescanner.ui.SettingsActivity { *; }

# Keep Jetpack Security Crypto & Tink key managers used by EncryptedSharedPreferences
-keep class androidx.security.crypto.** { *; }
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**
-dontwarn org.joda.time.**
-dontwarn com.google.errorprone.annotations.**

# Keep org.json if referenced indirectly
-keep class org.json.** { *; }

# Keep Kotlin coroutines metadata required at runtime
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}
-dontwarn kotlinx.coroutines.**
