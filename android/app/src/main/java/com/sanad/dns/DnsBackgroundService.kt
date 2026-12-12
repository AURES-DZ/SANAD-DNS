package com.sanad.dns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Background service to keep DNS engine running
 */
class DnsBackgroundService : Service() {
    
    private val TAG = "DnsBackgroundService"
    private val CHANNEL_ID = "sanad_dns_channel"
    private val NOTIFICATION_ID = 1001
    private val scope = CoroutineScope(Dispatchers.IO)
    private var sanadManager: SanadManager? = null
    
    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        sanadManager = SanadManager.getInstance(this)
    }
    
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        scope.launch {
            startDnsEngine()
        }
        
        // Start foreground service
        val notification = buildNotification()
        startForeground(NOTIFICATION_ID, notification)
        
        return START_STICKY
    }
    
    private suspend fun startDnsEngine() {
        val manager = SanadManager.getInstance(this)
        val configPath = getConfigPath()
        val success = manager.start(configPath)
        
        if (success) {
            Log.i(TAG, "DNS engine started in background")
        } else {
            Log.e(TAG, "Failed to start DNS engine in background")
            stopSelf()
        }
    }
    
    private fun getConfigPath(): String {
        val prefs = getSharedPreferences("sanad_prefs", Context.MODE_PRIVATE)
        return prefs.getString("config_path", "sanad.yaml") ?: "sanad.yaml"
    }
    
    private fun buildNotification(): Notification {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
        }
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(R.string.notification_text))
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .addAction(
                NotificationCompat.Action.Builder(
                    R.drawable.ic_stop,
                    getString(R.string.notification_stop),
                    PendingIntent.getBroadcast(
                        this, 0,
                        Intent(this, StopReceiver::class.java),
                        PendingIntent.FLAG_IMMUTABLE
                    )
                ).build()
            )
            .build()
    }
    
    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "SANAD-DNS Service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Background DNS filtering service"
                setShowBadge(false)
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }
    
    override fun onBind(intent: Intent?): IBinder? = null
    
    override fun onDestroy() {
        super.onDestroy()
        scope.cancel()
        sanadManager?.stop()
        Log.i(TAG, "Background service destroyed")
    }
}