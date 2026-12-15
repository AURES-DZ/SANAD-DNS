# SANAD-DNS ProGuard Rules

# Keep JNI native methods
-keepclasseswithmembernames class * {
    native <methods>;
}

# Keep SanadCore JNI class
-keep class com.sanad.dns.SanadCore { *; }

# Keep SanadManager and its inner classes
-keep class com.sanad.dns.SanadManager { *; }
-keep class com.sanad.dns.SanadManager$* { *; }

# Keep data classes
-keep class com.sanad.dns.SanadManager$EngineStats { *; }
-keep class com.sanad.dns.SanadManager$CacheStats { *; }
-keep class com.sanad.dns.SanadManager$QueryLogEntry { *; }
-keep class com.sanad.dns.SanadManager$QueryLogStats { *; }
-keep class com.sanad.dns.SanadManager$FilterRule { *; }
-keep class com.sanad.dns.SanadManager$FilterList { *; }

# Keep Gson for JSON serialization
-keep class com.google.gson.** { *; }
-keepattributes Signature
-keepattributes *Annotation*

# Keep Kotlin coroutines
-keep class kotlinx.coroutines.** { *; }

# Keep Room
-keep class androidx.room.** { *; }
-keepclassmembers class ** {
    @androidx.room.* *;
}

# Keep OkHttp/Retrofit
-keep class okhttp3.** { *; }
-keep class retrofit2.** { *; }
-keep class com.squareup.moshi.** { *; }

# Keep Material Components
-keep class com.google.android.material.** { *; }

# Keep Lifecycle
-keep class androidx.lifecycle.** { *; }

# Keep WorkManager
-keep class androidx.work.** { *; }

# Keep JNI bridge
-keep class com.sanad.dns.SanadCore { *; }
-keep class com.sanad.dns.SanadVpnService { *; }
-keep class com.sanad.dns.BootReceiver { *; }
-keep class com.sanad.dns.StopReceiver { *; }

# Don't obfuscate resource references
-keepclassmembers class **.R$* {
    public static <fields>;
}

# Keep parcelable classes
-keep class * implements android.os.Parcelable {
    public static final android.os.Parcelable$Creator *;
}

# Keep enum values
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}