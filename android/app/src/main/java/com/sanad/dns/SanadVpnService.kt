package com.sanad.dns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.sanad.dns.dns.DnsPacket
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.InetAddress

/**
 * SANAD-DNS VPN service.
 *
 * This is deliberately a DNS-only tunnel: the VPN interface owns one virtual
 * address, one /32 route to the virtual DNS server, and nothing else. Traffic
 * from other apps is not routed here, so this is not a full-tunnel VPN.
 *
 * IPv4/UDP DNS is supported. TCP, IPv6, DoH, DoT, and DoQ are not intercepted.
 */
class SanadVpnService : VpnService() {

    private val tag = "SanadVpnService"
    private val channelId = "sanad_vpn_channel"
    private val notificationId = 2001
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val writeMutex = Mutex()

    @Volatile
    private var running = false
    private val starting = java.util.concurrent.atomic.AtomicBoolean(false)
    private var vpnInterface: ParcelFileDescriptor? = null

    companion object {
        const val VPN_NAME = "SANAD-DNS"

        /** Virtual client address on the tunnel. */
        const val CLIENT_ADDRESS = "10.0.0.1"

        /** Virtual DNS server address; the only routed destination. */
        const val DNS_ADDRESS = "10.0.0.2"

        @Volatile
        private var vpnActive = false

        fun isVpnActive(@Suppress("UNUSED_PARAMETER") context: Context): Boolean = vpnActive

        /**
         * Start the service. VPN consent must already have been granted by an
         * Activity through [VpnService.prepare]; this method never claims the
         * tunnel is active before [VpnService.Builder.establish] succeeds.
         */
        fun startVpn(context: Context) {
            val intent = Intent(context, SanadVpnService::class.java)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stopVpn(context: Context) {
            context.stopService(Intent(context, SanadVpnService::class.java))
            vpnActive = false
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        createNotificationChannel()
        startForeground(notificationId, buildNotification())

        if (!running && starting.compareAndSet(false, true)) {
            scope.launch {
                try {
                    startTunnel()
                } finally {
                    starting.set(false)
                }
            }
        }
        return START_NOT_STICKY
    }

    private suspend fun startTunnel() {
        val manager = SanadManager.getInstance(this)
        val configPath = manager.ensureConfigPath()
        if (!manager.start(configPath)) {
            Log.e(tag, "DNS engine failed to start; refusing to establish the VPN")
            stopSelf()
            return
        }

        val dnsAddress = InetAddress.getByName(DNS_ADDRESS)
        val builder = Builder()
            .setSession(VPN_NAME)
            .setMtu(1500)
            .addAddress(CLIENT_ADDRESS, 24)
            .addDnsServer(dnsAddress)
            .addRoute(dnsAddress, 32)
            .allowFamily(OsConstants.AF_INET)
            // The engine's upstream sockets must bypass the tunnel or every
            // DNS query would loop back into this service.
            .addDisallowedApplication(packageName)

        val descriptor = try {
            builder.establish()
        } catch (error: Throwable) {
            Log.e(tag, "Failed to establish VPN interface", error)
            null
        }

        if (descriptor == null) {
            Log.e(tag, "VPN interface was not established")
            manager.stop()
            stopSelf()
            return
        }

        vpnInterface = descriptor
        running = true
        vpnActive = true
        Log.i(tag, "DNS-only VPN established (${CLIENT_ADDRESS} -> ${DNS_ADDRESS}/32)")

        scope.launch { readLoop(descriptor, manager, dnsAddress.address) }
    }

    private suspend fun readLoop(
        descriptor: ParcelFileDescriptor,
        manager: SanadManager,
        dnsAddress: ByteArray
    ) {
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val buffer = ByteArray(32_767)

        try {
            while (running) {
                val read = try {
                    input.read(buffer)
                } catch (error: IOException) {
                    if (running) Log.e(tag, "VPN read failed", error)
                    break
                }
                if (read <= 0) {
                    if (read < 0) break
                    continue
                }

                val query = DnsPacket.parseQuery(buffer, read) ?: continue
                if (!query.destinationAddress.contentEquals(dnsAddress)) continue

                val queryPayload = query.payload
                val clientAddress = addressString(query.sourceAddress)
                scope.launch {
                    val answer = try {
                        manager.processQuery(queryPayload, clientAddress, 0)
                    } catch (error: Throwable) {
                        Log.e(tag, "DNS engine query failed", error)
                        null
                    }

                    val payload = if (answer == null || answer.isEmpty()) {
                        DnsPacket.buildServfail(queryPayload) ?: return@launch
                    } else {
                        answer
                    }

                    val reply = DnsPacket.buildReply(query, payload)
                    try {
                        writeMutex.withLock {
                            output.write(reply)
                        }
                    } catch (error: IOException) {
                        if (running) Log.e(tag, "VPN write failed", error)
                    }
                }
            }
        } finally {
            try {
                input.close()
            } catch (_: IOException) {
            }
            try {
                output.close()
            } catch (_: IOException) {
            }
        }
    }

    private fun addressString(address: ByteArray): String {
        return address.joinToString(".") { (it.toInt() and 0xFF).toString() }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId,
                getString(R.string.vpn_notification_channel),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_notification_channel_description)
                setShowBadge(false)
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, channelId)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(getString(R.string.vpn_notification_text))
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }

    private fun shutdown() {
        running = false
        vpnActive = false
        vpnInterface?.close()
        vpnInterface = null
        scope.cancel()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        SanadManager.getInstance(this).stop()
    }

    override fun onRevoke() {
        Log.i(tag, "VPN permission revoked")
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }
}
