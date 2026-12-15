package com.sanad.dns

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Engine client used by [DnsPacketProcessor].
 *
 * Implemented in production by the VPN service on top of the existing JNI
 * `processQuery` bridge (SanadManager.processQueryBlocking -> SanadCore ->
 * Rust `Java_com_sanad_dns_SanadCore_processQuery`), and by fakes in JVM
 * unit tests. Returns raw DNS response wire bytes, `null` when the engine /
 * native library is unavailable, or an empty array when the Rust side
 * reports an error (see SanadManager.processQueryBlocking).
 */
fun interface DnsEngineClient {
    fun processQuery(queryBytes: ByteArray, clientIp: String, protocol: Int): ByteArray?
}

/** Why a packet was dropped. Every drop is explicit and counted; nothing is silent. */
enum class DropReason {
    /** Fewer bytes than a minimum IPv4 header. */
    TRUNCATED,

    /** Not IPv4 (e.g. IPv6). IPv6 interception is out of scope for this slice. */
    NOT_IPV4,

    /** IPv4 header/length fields are inconsistent with the captured packet size. */
    MALFORMED_IPV4,

    /** Fragmented IPv4 (MF set or non-zero fragment offset). Not reassembled in this slice. */
    FRAGMENTED_IPV4,

    /** Protocol is not UDP (e.g. TCP). TCP/DNS-over-TCP is out of scope for this slice. */
    NOT_UDP,

    /** UDP length field is inconsistent with the IPv4 total length. */
    MALFORMED_UDP,

    /** UDP destination port is not 53 (DNS). Non-DNS traffic is not forwarded in this slice. */
    NOT_DNS_PORT,

    /** UDP payload to port 53 is empty, so there is no DNS query to process. */
    EMPTY_DNS_PAYLOAD,

    /** Engine client returned null: native library / engine handle unavailable or JNI threw. */
    ENGINE_UNAVAILABLE,

    /**
     * Engine returned an empty array. The current Rust JNI maps engine-not-ready,
     * DNS parse failure and processing failure to an empty byte array, so those
     * cases are indistinguishable here and must all be treated as failure.
     */
    ENGINE_EMPTY_RESPONSE,

    /** Engine client threw instead of returning a response. */
    ENGINE_ERROR,

    /** Engine response would exceed the maximum IPv4 packet size. */
    RESPONSE_TOO_LARGE
}

/** Result of handling one captured packet. */
sealed class PacketOutcome {
    /** A fully rebuilt IPv4/UDP response packet to write back to TUN. */
    class Respond(val packet: ByteArray) : PacketOutcome()

    /** The packet was dropped for [reason]; see the counters in [DnsPacketProcessor.stats]. */
    class Drop(val reason: DropReason, val detail: String) : PacketOutcome()
}

/** Point-in-time snapshot of [DnsPacketProcessor] counters. */
data class PacketStats(
    val received: Long,
    val responded: Long,
    val dropped: Long,
    val dropsByReason: Map<DropReason, Long>
) {
    fun dropped(reason: DropReason): Long = dropsByReason[reason] ?: 0L
}

/**
 * Pure-Kotlin IPv4/UDP DNS packet processor for the VPN TUN loop.
 *
 * This class deliberately has no Android imports so the packet logic can be
 * unit-tested on the JVM with a fake [DnsEngineClient].
 *
 * Honest scope of this slice (documented here and in SanadVpnService, not hidden):
 * - IPv4 only; IPv6 packets are dropped as [DropReason.NOT_IPV4].
 * - UDP only; TCP (including DNS-over-TCP on port 53) is dropped as [DropReason.NOT_UDP].
 * - UDP destination port 53 only; other UDP traffic is dropped as [DropReason.NOT_DNS_PORT].
 * - Fragmented IPv4 packets are dropped as [DropReason.FRAGMENTED_IPV4] (no reassembly).
 * - No full-tunnel forwarding of non-DNS traffic in this slice: anything that is
 *   not a DNS query above is an explicit counted drop. It is never silently
 *   written back to TUN as a fake pass-through.
 *
 * A DNS query is handed to the engine as raw DNS wire bytes (the existing JNI
 * contract). The returned raw DNS response bytes are wrapped in a new
 * IPv4/UDP packet with swapped endpoints and recomputed checksums.
 *
 * [handle] is called serially from the single VPN packet-loop thread; the
 * engine call blocks that thread until the response arrives. There is no
 * pipelining in this slice.
 */
class DnsPacketProcessor(private val engine: DnsEngineClient) {

    companion object {
        /** Matches the Rust DnsProtocol mapping in crates/sanad-android: 0 = UDP. */
        const val PROTOCOL_UDP = 0
        const val DNS_PORT = 53

        private const val IPV4_VERSION = 4
        private const val MIN_IPV4_HEADER_BYTES = 20
        private const val UDP_HEADER_BYTES = 8
        private const val IPPROTO_UDP = 17
        private const val MAX_IPV4_PACKET_BYTES = 0xFFFF
    }

    private val receivedCounter = AtomicLong(0)
    private val respondedCounter = AtomicLong(0)
    private val droppedCounter = AtomicLong(0)
    private val dropsByReason = ConcurrentHashMap<DropReason, AtomicLong>()

    fun stats(): PacketStats = PacketStats(
        received = receivedCounter.get(),
        responded = respondedCounter.get(),
        dropped = droppedCounter.get(),
        dropsByReason = dropsByReason.mapValues { it.value.get() }
    )

    fun handle(packet: ByteArray): PacketOutcome {
        receivedCounter.incrementAndGet()

        if (packet.size < MIN_IPV4_HEADER_BYTES) {
            return drop(
                DropReason.TRUNCATED,
                "packet has ${packet.size} bytes, less than a minimum IPv4 header ($MIN_IPV4_HEADER_BYTES)"
            )
        }

        val version = (packet[0].toInt() and 0xF0) ushr 4
        if (version != IPV4_VERSION) {
            return drop(DropReason.NOT_IPV4, "IP version $version is not IPv4; IPv6 is out of scope")
        }

        val ihlBytes = (packet[0].toInt() and 0x0F) * 4
        if (ihlBytes < MIN_IPV4_HEADER_BYTES || ihlBytes > packet.size) {
            return drop(DropReason.MALFORMED_IPV4, "IHL is $ihlBytes bytes for a ${packet.size}-byte packet")
        }

        val flagsAndFragment = u16(packet, 6)
        val mfSet = (flagsAndFragment and 0x2000) != 0
        val fragmentOffset = flagsAndFragment and 0x1FFF
        if (mfSet || fragmentOffset != 0) {
            return drop(
                DropReason.FRAGMENTED_IPV4,
                "fragmented IPv4 (MF=$mfSet, offset=$fragmentOffset) is not reassembled in this slice"
            )
        }

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != IPPROTO_UDP) {
            return drop(DropReason.NOT_UDP, "IP protocol $protocol is not UDP; TCP is out of scope")
        }

        val totalLength = u16(packet, 2)
        if (totalLength < ihlBytes + UDP_HEADER_BYTES || totalLength > packet.size) {
            return drop(
                DropReason.MALFORMED_IPV4,
                "IPv4 total length $totalLength inconsistent with ${packet.size}-byte packet (IHL $ihlBytes)"
            )
        }

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = u16(packet, ihlBytes)
        val dstPort = u16(packet, ihlBytes + 2)
        if (dstPort != DNS_PORT) {
            return drop(DropReason.NOT_DNS_PORT, "UDP destination port $dstPort is not DNS ($DNS_PORT)")
        }

        val udpLength = u16(packet, ihlBytes + 4)
        if (udpLength < UDP_HEADER_BYTES || ihlBytes + udpLength > totalLength) {
            return drop(
                DropReason.MALFORMED_UDP,
                "UDP length $udpLength inconsistent with IPv4 total length $totalLength (IHL $ihlBytes)"
            )
        }

        val payloadLength = udpLength - UDP_HEADER_BYTES
        if (payloadLength == 0) {
            return drop(DropReason.EMPTY_DNS_PAYLOAD, "UDP payload to port $DNS_PORT is empty")
        }
        val payload = packet.copyOfRange(ihlBytes + UDP_HEADER_BYTES, ihlBytes + udpLength)
        val clientIp = formatIpv4(srcIp)

        val responseBytes = try {
            engine.processQuery(payload, clientIp, PROTOCOL_UDP)
        } catch (t: Throwable) {
            return drop(DropReason.ENGINE_ERROR, "engine threw ${t.javaClass.simpleName}: ${t.message}")
        }
        if (responseBytes == null) {
            return drop(
                DropReason.ENGINE_UNAVAILABLE,
                "engine client returned null (native library/engine unavailable or JNI failed)"
            )
        }
        if (responseBytes.isEmpty()) {
            return drop(
                DropReason.ENGINE_EMPTY_RESPONSE,
                "engine returned an empty response (Rust JNI error / unparsable query)"
            )
        }

        val responsePacketBytes = MIN_IPV4_HEADER_BYTES + UDP_HEADER_BYTES + responseBytes.size
        if (responsePacketBytes > MAX_IPV4_PACKET_BYTES) {
            return drop(
                DropReason.RESPONSE_TOO_LARGE,
                "engine response of ${responseBytes.size} bytes exceeds maximum IPv4 packet size"
            )
        }

        respondedCounter.incrementAndGet()
        return PacketOutcome.Respond(buildUdpResponsePacket(packet, srcIp, dstIp, srcPort, dstPort, responseBytes))
    }

    private fun drop(reason: DropReason, detail: String): PacketOutcome.Drop {
        droppedCounter.incrementAndGet()
        dropsByReason.getOrPut(reason) { AtomicLong(0) }.incrementAndGet()
        return PacketOutcome.Drop(reason, detail)
    }

    /**
     * Builds the response IPv4/UDP packet: endpoints swapped, IP ID copied from
     * the request (session correlation only), fresh TTL, recomputed checksums,
     * no IP options (UDP is stateless, so dropping request options is safe here).
     */
    private fun buildUdpResponsePacket(
        request: ByteArray,
        requestSrcIp: ByteArray,
        requestDstIp: ByteArray,
        requestSrcPort: Int,
        requestDstPort: Int,
        responsePayload: ByteArray
    ): ByteArray {
        val udpLength = UDP_HEADER_BYTES + responsePayload.size
        val totalLength = MIN_IPV4_HEADER_BYTES + udpLength
        val out = ByteArray(totalLength)

        // IPv4 header (20 bytes, no options).
        out[0] = 0x45 // version 4, IHL 5
        putU16(out, 2, totalLength)
        out[4] = request[4]
        out[5] = request[5]
        // Bytes 6-7: flags/fragment = 0 (DF not set, not fragmented).
        out[8] = 64 // TTL
        out[9] = IPPROTO_UDP.toByte()
        System.arraycopy(requestDstIp, 0, out, 12, 4) // response src = request dst
        System.arraycopy(requestSrcIp, 0, out, 16, 4) // response dst = request src
        putU16(out, 10, 0)
        putU16(out, 10, foldChecksum(onesComplementSum(0, out, 0, MIN_IPV4_HEADER_BYTES)))

        // UDP header.
        putU16(out, MIN_IPV4_HEADER_BYTES, requestDstPort) // response src port = request dst port (53)
        putU16(out, MIN_IPV4_HEADER_BYTES + 2, requestSrcPort) // response dst port = request src port
        putU16(out, MIN_IPV4_HEADER_BYTES + 4, udpLength)
        putU16(out, MIN_IPV4_HEADER_BYTES + 6, 0)
        System.arraycopy(responsePayload, 0, out, MIN_IPV4_HEADER_BYTES + UDP_HEADER_BYTES, responsePayload.size)

        // UDP checksum over pseudo-header (response src/dst) + UDP segment.
        val pseudoHeader = ByteArray(12)
        System.arraycopy(out, 12, pseudoHeader, 0, 8)
        pseudoHeader[9] = IPPROTO_UDP.toByte()
        putU16(pseudoHeader, 10, udpLength)
        var sum = onesComplementSum(0, pseudoHeader, 0, pseudoHeader.size)
        sum = onesComplementSum(sum, out, MIN_IPV4_HEADER_BYTES, udpLength)
        val udpChecksum = foldChecksum(sum).let { if (it == 0) 0xFFFF else it }
        putU16(out, MIN_IPV4_HEADER_BYTES + 6, udpChecksum)

        return out
    }

    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun putU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    private fun formatIpv4(ip: ByteArray): String =
        ip.joinToString(".") { (it.toInt() and 0xFF).toString() }

    private fun onesComplementSum(initial: Int, data: ByteArray, offset: Int, length: Int): Int {
        var sum = initial
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        return sum
    }

    private fun foldChecksum(sum: Int): Int {
        var s = sum
        while ((s ushr 16) != 0) {
            s = (s and 0xFFFF) + (s ushr 16)
        }
        return s.inv() and 0xFFFF
    }
}
