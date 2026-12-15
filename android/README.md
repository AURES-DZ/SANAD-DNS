# SANAD-DNS Android

Android application for SANAD-DNS - A local DNS server with ad-blocking, parental control, and privacy protection.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      Android App (Kotlin)                   │
├─────────────────────────────────────────────────────────────┤
│  SanadManager (Kotlin)                                      │
│  ├── Lifecycle management                                   │
│  ├── VPN integration (SanadVpnService)                      │
│  ├── Background service (DnsBackgroundService)              │
│  └── Reactive UI state (Flows/LiveData)                     │
├─────────────────────────────────────────────────────────────┤
│  JNI Bridge (C++)                                           │
│  ├── Loads libsanad_android.so                              │
│  └── Forwards JNI calls to Rust                             │
├─────────────────────────────────────────────────────────────┤
│  Rust Core (sanad-android crate)                            │
│  ├── SanadDnsEngine (dns-engine)                            │
│  ├── Filter Engine (filter-index)                           │
│  ├── DNS Cache (dns-cache)                                  │
│  ├── Query Logger (query-logger)                            │
│  ├── Policy Engine (policy-engine)                          │
│  └── Config Engine (config-engine)                          │
└─────────────────────────────────────────────────────────────┘
```

## Prerequisites

- **Android NDK r26+** (r26.1.10909125 recommended)
- **Android SDK** with build-tools 34.0.0, platform 34
- **Rust 1.75+** with Android targets:
  - `aarch64-linux-android` (ARM64)
  - `armv7-linux-androideabi` (ARM32)
  - `x86_64-linux-android` (x86_64)
  - `i686-linux-android` (x86)
- **cargo-ndk** (`cargo install cargo-ndk`)

## Environment Setup

```bash
# Set NDK path
export ANDROID_NDK_HOME=/opt/android-ndk-r26c
export ANDROID_SDK_ROOT=$HOME/Android/Sdk

# Add to PATH
export PATH=$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:$PATH
export PATH=$ANDROID_SDK_ROOT/platform-tools:$PATH

# Install Android targets
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android

# Install cargo-ndk
cargo install cargo-ndk
```

## Building

### Quick Build (using script)

```bash
cd android
./build-android.sh
```

### Manual Build

```bash
# 1. Build Rust library for all targets
cd crates/sanad-android
cargo ndk --target aarch64-linux-android --platform 24 --build --release
cargo ndk --target armv7-linux-androideabi --platform 24 --build --release
cargo ndk --target x86_64-linux-android --platform 24 --build --release
cargo ndk --target i686-linux-android --platform 24 --build --release

# 2. Copy .so files to jniLibs
# (The build script does this automatically)

# 3. Build APK
cd android
./gradlew assembleDebug
```

### Release Build

```bash
# Configure signing in local.properties or gradle.properties
# keystore.path=/path/to/keystore
# keystore.password=***
# key.alias=***
# key.password=***

./gradlew assembleRelease
```

## Project Structure

```
android/
├── app/
│   ├── src/main/
│   │   ├── java/com/sanad/dns/
│   │   │   ├── SanadCore.java          # JNI interface
│   │   │   ├── SanadManager.kt         # High-level Kotlin API
│   │   │   ├── SanadVpnService.kt      # VPN service for DNS interception
│   │   │   ├── DnsBackgroundService.kt # Foreground service
│   │   │   ├── BootReceiver.kt         # Auto-start on boot
│   │   │   ├── MainActivity.kt         # Main dashboard
│   │   │   ├── FilterListsActivity.kt  # Filter list management
│   │   │   ├── CustomRulesActivity.kt  # Custom rule management
│   │   │   ├── QueryLogActivity.kt     # Query log viewer
│   │   │   ├── DnsSettingsActivity.kt  # DNS configuration
│   │   │   ├── ParentalControlActivity.kt # Parental controls
│   │   │   ├── SettingsActivity.kt     # General settings
│   │   │   └── AboutActivity.kt        # About screen
│   │   ├── cpp/
│   │   │   ├── CMakeLists.txt          # CMake for JNI bridge
│   │   │   └── sanad_jni_bridge.cpp    # C++ JNI bridge
│   │   ├── jniLibs/                    # Prebuilt .so files (per ABI)
│   │   │   ├── arm64-v8a/
│   │   │   ├── armeabi-v7a/
│   │   │   ├── x86_64/
│   │   │   └── x86/
│   │   ├── res/
│   │   │   ├── layout/                 # XML layouts
│   │   │   ├── values/                 # Strings, colors, styles
│   │   │   ├── xml/                    # Preferences, network config
│   │   │   ├── drawable/               # Drawables
│   │   │   └── mipmap-*/               # App icons
│   │   └── AndroidManifest.xml
│   ├── build.gradle.kts
│   └── proguard-rules.pro
├── build.gradle.kts
├── settings.gradle.kts
├── gradle.properties
├── gradle/wrapper/
└── build-android.sh
```

## Key Components

### SanadCore.java
JNI interface to the Rust library. All native methods are implemented in the `sanad-android` Rust crate.

```java
// Initialize engine
long handle = SanadCore.initEngine(configPath);

// Process DNS query
byte[] response = SanadCore.processQuery(handle, queryBytes, clientIp, protocol);

// Get statistics
String statsJson = SanadCore.getStatsJson(handle);

// Shutdown
SanadCore.shutdownEngine(handle);
```

### SanadManager.kt
High-level Kotlin wrapper with coroutines, Flow support, and lifecycle awareness.

```kotlin
val manager = SanadManager.getInstance(context)

// Start engine
manager.start("sanad.yaml")

// Get stats as Flow
manager.statsFlow.collect { stats ->
    // Update UI
}

// Process query (for VPN)
val response = manager.processQuery(query, clientIp, protocol)
```

### SanadVpnService.kt
Android VPN service that intercepts DNS traffic (port 53) and routes it through the SANAD-DNS engine.

```kotlin
// Start VPN (requires user permission)
SanadVpnService.startVpn(context)

// Stop VPN
SanadVpnService.stopVpn(context)
```

## Configuration

The app uses a YAML configuration file (`sanad.yaml`) compatible with the desktop version. Place it in:
- Assets: `app/src/main/assets/sanad.yaml` (bundled)
- Internal storage: `context.filesDir/sanad.yaml` (user config)

Example minimal config:
```yaml
dns:
  upstream:
    - "https://dns.adguard.com/dns-query"
    - "tls://dns.adguard.com"
  bootstrap_dns: ["9.9.9.9", "1.1.1.1"]
  cache_size: 10000
  enable_dnssec: true

filtering:
  enabled: true
  filter_lists:
    - name: "AdGuard Base"
      url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
      enabled: true
```

## Testing

### Unit Tests
```bash
cd android
./gradlew test
```

### Instrumented Tests
```bash
./gradlew connectedAndroidTest
```

### Rust Tests
```bash
cd ../crates/sanad-android
cargo test --target aarch64-linux-android
```

## Debugging

### Logcat
```bash
adb logcat -s SanadCore SanadManager SanadVpnService AppConfig
```

### Native Debugging
```bash
# Build with debug symbols
cargo ndk --target aarch64-linux-android --platform 24 --build

# Use lldb
lldb -- o /path/to/app --arch arm64
```

## Troubleshooting

### "Native library not found"
- Ensure `.so` files are in `app/src/main/jniLibs/<abi>/`
- Check ABI matches device architecture
- Verify `System.loadLibrary("sanad_android")` in `SanadCore.java`

### "JNI_OnLoad failed"
- Check NDK version compatibility
- Ensure Rust crate is built with `cdylib` crate-type
- Verify function signatures match JNI declarations

### VPN permission denied
- User must grant permission via system dialog
- Check `VpnService.prepare(context)` returns null (already granted)

### Build fails with "undefined reference"
- Check linker flags in `Cargo.toml`
- Ensure all dependencies support target architecture
- Try `cargo clean` and rebuild

## Performance Notes

- Rust library uses `panic=abort` and `lto=true` for size optimization
- JNI calls have overhead; batch operations when possible
- DNS cache runs in Rust; minimal data crossing JNI boundary
- VPN service processes packets on IO dispatcher

## License

GPL-3.0 - See LICENSE file in project root.