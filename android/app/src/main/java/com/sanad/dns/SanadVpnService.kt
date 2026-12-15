package com.sanad.dns

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * SANAD-DNS VPN Service — DNS-only packet loop (this slice).
 *
 * Honest scope: IPv4/UDP DNS (destination port 53) only. Packets entering TUN
 * that are not UDP-to-port-53 DNS queries — TCP, IPv6, fragmented IPv4, other
 * UDP ports, malformed packets — are dropped and counted by
 * [DnsPacketProcessor]; they are never silently written back to TUN as a fake
 * pass-through. There is no TCP/IPv6 interception and no full-tunnel
 * forwarding in this slice. The app's own traffic is excluded from the VPN
 * (addDisallowedApplication below), so the engine's upstream queries leave
 * via normal sockets instead of looping back into TUN.
 *
 * Packet flow:
 * TUN read -> [DnsPacketProcessor.handle] -> SanadManager.processQueryBlocking
 * -> SanadCore.processQuery (JNI, existing Rust bridge) -> raw DNS response
 * bytes -> rebuilt IPv4/UDP response packet -> written back to TUN.
 * Engine absent / JNI failure / empty Rust response is an explicit counted
 * drop (see [DropReason]), published in [lastPacketError] / [droppedPacketCount]
 * and logged. Processing is serial: one query at a time on the packet-loop
 * thread (upstream latency applies per query; no pipelining in this slice).
 * No real-device behaviour is claimed by the CI unit tests for this logic.
 */
class SanadVpnService : VpnService() {

    private val TAG = "SanadVpnService"
    private var vpnInterface: ParcelFileDescriptor? = null
    private var isRunning = false
    private val scope = CoroutineScope(Dispatchers.IO)

    /** Set before the packet loop starts; used only by that single loop thread. */
    private var packetProcessor: DnsPacketProcessor? = null

    /** Drop reasons already logged at warning level (routine non-DNS drops are throttled). */
    private val loggedDropReasons = mutableSetOf<DropReason>()

    companion object {
        const val VPN_NAME = "SANAD-DNS"
        const val DNS_PORT = 53

        @Volatile
        private var _isVpnActive = false

        @Volatile
        private var _lastPacketError: String? = null

        @Volatile
        private var _droppedPackets: Long = 0

        @Volatile
        private var _respondedPackets: Long = 0

        fun isVpnActive(context: Context): Boolean {
            return _isVpnActive
        }

        /** Last explicit packet-drop reason/detail, or a VPN/engine start failure. */
        fun lastPacketError(): String? = _lastPacketError

        /** Total packets dropped by the current/last packet-loop run (see DnsPacketProcessor). */
        fun droppedPacketCount(): Long = _droppedPackets

        /** Total DNS packets answered by the engine in the current/last packet-loop run. */
        fun respondedPacketCount(): Long = _respondedPackets

        fun startVpn(context: Context) {
            val intent = VpnService.prepare(context)
            if (intent != null) {
                // Need user permission
                context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } else {
                _isVpnActive = true
                context.startService(Intent(context, SanadVpnService::class.java))
            }
        }

        fun stopVpn(context: Context) {
            _isVpnActive = false
            context.stopService(Intent(context, SanadVpnService::class.java))
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!isRunning) {
            startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        scope.launch {
            try {
                // Ensure the engine is actually up before establishing TUN.
                // Fail closed: without an engine we stop instead of pretending
                // to filter traffic (the old code established TUN and then
                // passed every packet through untouched).
                val manager = SanadManager.getInstance(this@SanadVpnService)
                val configPath = getSharedPreferences("sanad_prefs", Context.MODE_PRIVATE)
                    .getString("config_path", "sanad.yaml") ?: "sanad.yaml"
                if (!manager.start(configPath)) {
                    val message = "DNS engine unavailable: SanadManager.start(config=$configPath) " +
                        "returned false; VPN not established (fail-closed, no pass-through)"
                    Log.e(TAG, message)
                    _lastPacketError = message
                    _isVpnActive = false
                    stopSelf()
                    return@launch
                }

                // Configure VPN. Route is unchanged from before; note that in
                // this DNS-only slice non-DNS packets captured by this route
                // are dropped+counted by DnsPacketProcessor (see class doc).
                val builder = Builder()
                    .setSession(VPN_NAME)
                    .addAddress("10.0.0.1", 24) // Virtual IP for VPN interface
                    .addDnsServer("10.0.0.1") // Our DNS server
                    .addRoute("0.0.0.0", 0) // Route all traffic into TUN for inspection
                    .setMtu(1500)

                // The engine's own upstream traffic must bypass TUN, otherwise
                // it would loop back into this service.
                builder.addDisallowedApplication(packageName)

                vpnInterface = builder.establish()

                if (vpnInterface != null) {
                    isRunning = true
                    _isVpnActive = true
                    _lastPacketError = null
                    _droppedPackets = 0
                    _respondedPackets = 0
                    loggedDropReasons.clear()
                    Log.i(TAG, "VPN interface established; starting real IPv4/UDP DNS packet loop")

                    packetProcessor = DnsPacketProcessor(object : DnsEngineClient {
                        override fun processQuery(
                            queryBytes: ByteArray,
                            clientIp: String,
                            protocol: Int
                        ): ByteArray? {
                            // Blocks this IO packet-loop thread on JNI/engine
                            // (including upstream), serially, by design.
                            return manager.processQueryBlocking(queryBytes, clientIp, protocol)
                        }
                    })

                    processPackets()
                } else {
                    val message = "Failed to establish VPN interface"
                    Log.e(TAG, message)
                    _lastPacketError = message
                    _isVpnActive = false
                    stopSelf()
                }

            } catch (e: Exception) {
                val message = "VPN start failed: ${e.message}"
                Log.e(TAG, message, e)
                _lastPacketError = message
                _isVpnActive = false
                stopSelf()
            }
        }
    }

    private fun processPackets() {
        val processor = packetProcessor
        val pfd = vpnInterface
        if (processor == null || pfd == null) {
            Log.e(TAG, "Packet loop not started: processor=${processor != null}, interface=${pfd != null}")
            return
        }
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(65536)

        scope.launch {
            while (isRunning) {
                try {
                    val bytesRead = inputStream.read(buffer)
                    when {
                        bytesRead > 0 -> {
                            val packet = buffer.copyOfRange(0, bytesRead)
                            when (val outcome = processor.handle(packet)) {
                                is PacketOutcome.Respond -> {
                                    outputStream.write(outcome.packet)
                                    publishStats(processor)
                                }
                                is PacketOutcome.Drop -> {
                                    // Explicit drop: counted + published +
                                    // logged, and deliberately NOT written
                                    // back to TUN (no fake pass-through).
                                    publishStats(processor)
                                    _lastPacketError = "${outcome.reason}: ${outcome.detail}"
                                    logDrop(outcome, processor.stats())
                                }
                            }
                        }
                        bytesRead == 0 -> {
                            // No packet available right now; keep looping.
                            continue
                        }
                        else -> {
                            Log.e(TAG, "TUN input ended (read returned $bytesRead); stopping packet loop")
                            isRunning = false
                            _isVpnActive = false
                            break
                        }
                    }
                } catch (e: Exception) {
                    if (isRunning) {
                        Log.e(TAG, "Packet processing error", e)
                        _lastPacketError = "Packet processing error: ${e.javaClass.simpleName}: ${e.message}"
                    }
                }
            }
        }
    }

    private fun publishStats(processor: DnsPacketProcessor) {
        val stats = processor.stats()
        _droppedPackets = stats.dropped
        _respondedPackets = stats.responded
    }

    /**
     * Log policy for drops: engine failures are always error-logged; malformed
     * packets are warning-logged; routine out-of-scope traffic (non-DNS UDP,
     * TCP, IPv6) is logged on first occurrence per reason and then every
     * 1000th drop, because the 0.0.0.0/0 route captures all device traffic.
     * The counters themselves always increment, so no drop is untraced.
     */
    private fun logDrop(drop: PacketOutcome.Drop, stats: PacketStats) {
        val message =
            "Dropping packet (${drop.reason}): ${drop.detail}; dropped=${stats.dropped} " +
                "responded=${stats.responded} byReason=${stats.dropsByReason}"
        when (drop.reason) {
            DropReason.ENGINE_UNAVAILABLE,
            DropReason.ENGINE_ERROR,
            DropReason.ENGINE_EMPTY_RESPONSE -> Log.e(TAG, message)
            DropReason.NOT_IPV4,
            DropReason.NOT_UDP,
            DropReason.NOT_DNS_PORT -> {
                if (loggedDropReasons.add(drop.reason) || stats.dropped(drop.reason) % 1000L == 0L) {
                    Log.w(TAG, message)
                }
            }
            else -> Log.w(TAG, message)
        }
    }

    override fun onRevoke() {
        super.onRevoke()
        isRunning = false
        _isVpnActive = false
        vpnInterface?.close()
        vpnInterface = null
        Log.i(TAG, "VPN revoked")
    }

    override fun onDestroy() {
        super.onDestroy()
        isRunning = false
        _isVpnActive = false
        scope.cancel()
        vpnInterface?.close()
        vpnInterface = null
        Log.i(TAG, "VPN service destroyed")
    }
}
