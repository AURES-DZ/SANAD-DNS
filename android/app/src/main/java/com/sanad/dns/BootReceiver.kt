package com.sanad.dns

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import androidx.core.content.ContextCompat

/**
 * Resumes **protection** (the VPN service, which owns the engine) after boot.
 *
 * Before: this receiver started `DnsBackgroundService`, i.e. an engine-only
 * service with no VPN, which left the UI and the notification disagreeing and
 * created a second engine owner. The VPN service is now the only owner.
 *
 * Android only lets a VpnService start without user interaction once consent
 * has been granted, so when [VpnService.prepare] still returns an intent we log
 * and do nothing instead of starting an engine that filters nothing. Some
 * Android versions also refuse a background foreground-service start; the
 * attempt is therefore guarded and its failure is logged rather than crashing
 * the boot.
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (!AppConfig.isAutoStartEnabled(context)) {
            Log.i(TAG, "auto_start disabled; not starting protection")
            return
        }
        if (VpnService.prepare(context) != null) {
            Log.w(TAG, "VPN consent not granted; cannot resume protection after boot")
            return
        }

        try {
            Log.i(TAG, "Resuming SANAD-DNS protection after boot")
            ContextCompat.startForegroundService(
                context,
                Intent(context, SanadVpnService::class.java)
            )
        } catch (t: Throwable) {
            // Documented limit: the OS may refuse a background FGS start. The
            // user then starts protection from the app; nothing pretends it is on.
            Log.e(TAG, "Could not resume protection after boot: ${t.javaClass.simpleName}", t)
        }
    }

    private companion object {
        const val TAG = "BootReceiver"
    }
}
