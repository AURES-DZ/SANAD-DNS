package com.sanad.dns

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * Notification "stop" action. It stops the VPN service, which is also the owner
 * of the engine, so the engine no longer outlives the VPN (the old receiver
 * stopped `DnsBackgroundService`, which used to shut the engine down underneath
 * a still-running VPN).
 */
class StopReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        Log.i("StopReceiver", "Stop action received; stopping protection")
        SanadVpnService.stopVpn(context)
    }
}
