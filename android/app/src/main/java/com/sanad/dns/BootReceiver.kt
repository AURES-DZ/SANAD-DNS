package com.sanad.dns

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log

class BootReceiver : BroadcastReceiver() {
    
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            
            val prefs = context.getSharedPreferences("sanad_prefs", Context.MODE_PRIVATE)
            // Auto-start is opt-in. The MVP never starts the engine or VPN on boot
            // unless the user explicitly enabled it.
            val autoStart = prefs.getBoolean("auto_start", false)
            
            if (autoStart) {
                Log.i("BootReceiver", "Auto-starting SANAD-DNS")
                val serviceIntent = Intent(context, DnsBackgroundService::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(serviceIntent)
                } else {
                    context.startService(serviceIntent)
                }
            }
        }
    }
}