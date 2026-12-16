package com.sanad.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Modifier

/**
 * Regression guard for the JNI binding between [SanadCore] and the Rust
 * cdylib (`crates/sanad-android`), runnable on the JVM in CI with no device.
 *
 * The Rust side exports `Java_com_sanad_dns_SanadCore_*` symbols. The JNI
 * mangling derives the class part from the *declaring* class of the native
 * method, so the Kotlin `external fun`s must be declared on `SanadCore`
 * itself. They used to live in `SanadCore`'s companion object, which made
 * the runtime look for `Java_com_sanad_dns_SanadCore_00024Companion_*`
 * symbols that do not exist: the first native call threw
 * UnsatisfiedLinkError and the engine could never start.
 *
 * This test only inspects declarations via reflection. It never instantiates
 * [SanadCore] (whose constructor calls System.loadLibrary) and never invokes
 * a native method, so it needs no emulator and no device. Before the fix it
 * fails because `SanadCore` itself declares no native methods; after the fix
 * it passes.
 */
class SanadCoreJniBindingTest {

    /** Names of every Kotlin external bound to a Rust JNI export. */
    private val expectedNativeMethods = setOf(
        "initEngine",
        "shutdownEngine",
        "processQuery",
        "getStats",
        "getCacheStats",
        "getFilterStats",
        "reloadConfig",
        "clearCache",
        "prefetchDomains",
        "queryLog",
        "getQueryLogStats",
        "exportQueryLogCsv",
        "addCustomRule",
        "removeCustomRule",
        "getCustomRules",
        "updateFilterList",
        "getFilterLists",
        "getDiagnosticsStatus",
        "runDiagnostics",
        "getDiagnosticsHotspots",
        "startMcpServer",
        "stopMcpServer",
        "isMcpServerRunning",
    )

    private fun nativeMethodNames(clazz: Class<*>): Set<String> =
        clazz.declaredMethods
            .filter { Modifier.isNative(it.modifiers) }
            .map { it.name }
            .toSet()

    @Test
    fun nativeMethodsAreDeclaredOnSanadCoreItself() {
        assertEquals(expectedNativeMethods, nativeMethodNames(SanadCore::class.java))
    }

    @Test
    fun noNativeMethodsHideInCompanionObject() {
        // After the fix there is no companion object at all; if one ever
        // reappears it must not carry native declarations, or the JNI
        // mangling mismatch comes back.
        val companion = try {
            Class.forName("com.sanad.dns.SanadCore\$Companion")
        } catch (e: ClassNotFoundException) {
            null
        }
        if (companion != null) {
            assertTrue(
                "native methods must not be declared on SanadCore\$Companion: " +
                    "${nativeMethodNames(companion)}",
                nativeMethodNames(companion).isEmpty()
            )
        }
    }
}
