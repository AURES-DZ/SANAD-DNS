package com.sanad.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for [DnsPacketProcessor] with a fake engine.
 *
 * These tests cover packet parsing/routing and response rebuilding only.
 * They do not exercise a real device, a real TUN interface, or the Rust
 * engine; the engine is replaced by [FakeEngine] below.
 */
class DnsPacketProcessorTest {

    /** Opaque DNS wire bytes: the processor must forward them without interpreting them. */
    private val dnsQuery: ByteArray = byteArrayOf(
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 'w'.code.toByte(), 'w'.code.toByte(), 'w'.code.toByte(), 0x00,
        0x00, 0x01, 0x00, 0x01
    )

    private val dnsResponse: ByteArray = byteArrayOf(
        0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x03, 'w'.code.toByte(), 'w'.code.toByte(),
        'w'.code.toByte(), 0x00, 0x00, 0x01, 0x00, 0x01
    )

    private class FakeEngine(
        var responder: (ByteArray, String, Int) -> ByteArray?
    ) : DnsEngineClient {
        var calls: Int = 0
        var lastQuery: ByteArray? = null
        var lastClientIp: String? = null
        var lastProtocol: Int? = null

        override fun processQuery(queryBytes: ByteArray, clientIp: String, protocol: Int): ByteArray? {
            calls++
            lastQuery = queryBytes.copyOf()
            lastClientIp = clientIp
            lastProtocol = protocol
            return responder(queryBytes, clientIp, protocol)
        }
    }

    @Test
    fun dnsUdpQueryIsForwardedAndResponseIsRebuiltWithSwappedEndpointsAndValidChecksums() {
        val engine = FakeEngine { _, _, _ -> dnsResponse.copyOf() }
        val processor = DnsPacketProcessor(engine)
        val packet = ipv4Packet(
            srcIp = intArrayOf(10, 0, 0, 2),
            srcPort = 5353,
            dstIp = intArrayOf(10, 0, 0, 1),
            dstPort = DnsPacketProcessor.DNS_PORT,
            payload = dnsQuery
        )

        val outcome = processor.handle(packet)

        assertTrue("expected Respond but was $outcome", outcome is PacketOutcome.Respond)
        outcome as PacketOutcome.Respond

        // Forwarded verbatim to the engine with the source IP and UDP protocol (0).
        assertEquals(1, engine.calls)
        assertArrayEquals(dnsQuery, engine.lastQuery)
        assertEquals("10.0.0.2", engine.lastClientIp)
        assertEquals(DnsPacketProcessor.PROTOCOL_UDP, engine.lastProtocol)

        val response = outcome.packet
        assertEquals(0x45.toByte(), response[0]) // IPv4, IHL 5, no options in response
        assertEquals(20 + 8 + dnsResponse.size, u16(response, 2))
        assertEquals(17, response[9].toInt() and 0xFF) // UDP
        assertArrayEquals(byteArrayOf(10, 0, 0, 1), response.copyOfRange(12, 16)) // src = 10.0.0.1
        assertArrayEquals(byteArrayOf(10, 0, 0, 2), response.copyOfRange(16, 20)) // dst = 10.0.0.2
        assertEquals(DnsPacketProcessor.DNS_PORT, u16(response, 20)) // src port 53
        assertEquals(5353, u16(response, 22)) // dst port = original src port
        assertEquals(8 + dnsResponse.size, u16(response, 24)) // UDP length
        assertArrayEquals(
            dnsResponse,
            response.copyOfRange(28, response.size)
        )

        // Checksums recomputed independently here must fold to 0xFFFF.
        assertEquals(0xFFFF, foldedSum(response, 0, 20))
        val udpLength = u16(response, 24)
        assertEquals(0xFFFF, foldedSum(response, 20, udpLength, pseudoHeaderOf(response, udpLength)))

        val stats = processor.stats()
        assertEquals(1L, stats.received)
        assertEquals(1L, stats.responded)
        assertEquals(0L, stats.dropped)
    }

    @Test
    fun nonDnsUdpPortIsDroppedWithoutCallingEngine() {
        val engine = FakeEngine { _, _, _ -> dnsResponse.copyOf() }
        val processor = DnsPacketProcessor(engine)
        val packet = ipv4Packet(
            srcIp = intArrayOf(10, 0, 0, 2),
            srcPort = 5353,
            dstIp = intArrayOf(10, 0, 0, 1),
            dstPort = 443,
            payload = dnsQuery
        )

        val outcome = processor.handle(packet)

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.NOT_DNS_PORT, outcome.reason)
        assertEquals(0, engine.calls)
        assertEquals(1L, processor.stats().dropped(DropReason.NOT_DNS_PORT))
        assertEquals(1L, processor.stats().dropped)
        assertEquals(0L, processor.stats().responded)
    }

    @Test
    fun tcpPacketIsDroppedWithoutCallingEngine() {
        val engine = FakeEngine { _, _, _ -> dnsResponse.copyOf() }
        val processor = DnsPacketProcessor(engine)
        // Same layout with protocol 6 (TCP). DNS-over-TCP is out of scope.
        val packet = ipv4Packet(
            srcIp = intArrayOf(10, 0, 0, 2),
            srcPort = 5353,
            dstIp = intArrayOf(10, 0, 0, 1),
            dstPort = DnsPacketProcessor.DNS_PORT,
            payload = dnsQuery,
            protocol = 6
        )

        val outcome = processor.handle(packet)

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.NOT_UDP, outcome.reason)
        assertEquals(0, engine.calls)
        assertEquals(1L, processor.stats().dropped(DropReason.NOT_UDP))
    }

    @Test
    fun ipv6PacketIsDroppedWithoutCallingEngine() {
        val engine = FakeEngine { _, _, _ -> dnsResponse.copyOf() }
        val processor = DnsPacketProcessor(engine)
        val packet = ByteArray(40)
        packet[0] = 0x60 // version 6

        val outcome = processor.handle(packet)

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.NOT_IPV4, outcome.reason)
        assertEquals(0, engine.calls)
        assertEquals(1L, processor.stats().dropped(DropReason.NOT_IPV4))
    }

    @Test
    fun truncatedPacketIsDropped() {
        val engine = FakeEngine { _, _, _ -> dnsResponse.copyOf() }
        val processor = DnsPacketProcessor(engine)

        val outcome = processor.handle(byteArrayOf(0x45, 0, 0, 20, 0, 1, 0, 0, 64, 17))

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.TRUNCATED, outcome.reason)
        assertEquals(0, engine.calls)
    }

    @Test
    fun fragmentedIpv4PacketIsDropped() {
        val engine = FakeEngine { _, _, _ -> dnsResponse.copyOf() }
        val processor = DnsPacketProcessor(engine)
        val packet = ipv4Packet(
            srcIp = intArrayOf(10, 0, 0, 2),
            srcPort = 5353,
            dstIp = intArrayOf(10, 0, 0, 1),
            dstPort = DnsPacketProcessor.DNS_PORT,
            payload = dnsQuery,
            flagsAndFragment = 0x2000 // MF set
        )

        val outcome = processor.handle(packet)

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.FRAGMENTED_IPV4, outcome.reason)
        assertEquals(0, engine.calls)
    }

    @Test
    fun malformedUdpLengthIsDropped() {
        val engine = FakeEngine { _, _, _ -> dnsResponse.copyOf() }
        val processor = DnsPacketProcessor(engine)
        val packet = ipv4Packet(
            srcIp = intArrayOf(10, 0, 0, 2),
            srcPort = 5353,
            dstIp = intArrayOf(10, 0, 0, 1),
            dstPort = DnsPacketProcessor.DNS_PORT,
            payload = dnsQuery,
            udpLengthOverride = 4 // smaller than a UDP header
        )

        val outcome = processor.handle(packet)

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.MALFORMED_UDP, outcome.reason)
        assertEquals(0, engine.calls)
    }

    @Test
    fun engineUnavailableIsAnExplicitCountedDrop() {
        val engine = FakeEngine { _, _, _ -> null }
        val processor = DnsPacketProcessor(engine)
        val packet = ipv4Packet(
            srcIp = intArrayOf(10, 0, 0, 2),
            srcPort = 5353,
            dstIp = intArrayOf(10, 0, 0, 1),
            dstPort = DnsPacketProcessor.DNS_PORT,
            payload = dnsQuery
        )

        val outcome = processor.handle(packet)

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.ENGINE_UNAVAILABLE, outcome.reason)
        assertEquals(1, engine.calls)
        assertEquals(1L, processor.stats().dropped(DropReason.ENGINE_UNAVAILABLE))
        assertEquals(0L, processor.stats().responded)
    }

    @Test
    fun engineEmptyResponseIsAnExplicitCountedDrop() {
        // The Rust JNI returns an empty array on engine/parse/process errors.
        val engine = FakeEngine { _, _, _ -> ByteArray(0) }
        val processor = DnsPacketProcessor(engine)
        val packet = ipv4Packet(
            srcIp = intArrayOf(10, 0, 0, 2),
            srcPort = 5353,
            dstIp = intArrayOf(10, 0, 0, 1),
            dstPort = DnsPacketProcessor.DNS_PORT,
            payload = dnsQuery
        )

        val outcome = processor.handle(packet)

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.ENGINE_EMPTY_RESPONSE, outcome.reason)
        assertEquals(1L, processor.stats().dropped(DropReason.ENGINE_EMPTY_RESPONSE))
        assertEquals(0L, processor.stats().responded)
    }

    @Test
    fun engineExceptionIsAnExplicitCountedDrop() {
        val engine = FakeEngine { _, _, _ -> throw RuntimeException("jni boom") }
        val processor = DnsPacketProcessor(engine)
        val packet = ipv4Packet(
            srcIp = intArrayOf(10, 0, 0, 2),
            srcPort = 5353,
            dstIp = intArrayOf(10, 0, 0, 1),
            dstPort = DnsPacketProcessor.DNS_PORT,
            payload = dnsQuery
        )

        val outcome = processor.handle(packet)

        assertTrue(outcome is PacketOutcome.Drop)
        outcome as PacketOutcome.Drop
        assertEquals(DropReason.ENGINE_ERROR, outcome.reason)
        assertEquals(1L, processor.stats().dropped(DropReason.ENGINE_ERROR))
        assertEquals(0L, processor.stats().responded)
    }

    // ---------- packet builders / independent checksum verification ----------

    private fun ipv4Packet(
        srcIp: IntArray,
        srcPort: Int,
        dstIp: IntArray,
        dstPort: Int,
        payload: ByteArray,
        protocol: Int = 17,
        flagsAndFragment: Int = 0,
        udpLengthOverride: Int? = null
    ): ByteArray {
        val ihl = 20
        val udpLength = udpLengthOverride ?: (8 + payload.size)
        val totalLength = ihl + 8 + payload.size
        val packet = ByteArray(totalLength)
        packet[0] = 0x45
        putU16(packet, 2, totalLength)
        putU16(packet, 4, 0x1234) // IP ID
        putU16(packet, 6, flagsAndFragment)
        packet[8] = 64
        packet[9] = protocol.toByte()
        // Incoming IP/UDP checksums left at 0: the processor does not verify
        // them (IPv4 UDP allows a zero checksum), and tests verify the
        // processor's *outgoing* checksums independently below.
        srcIp.forEachIndexed { index, octet -> packet[12 + index] = octet.toByte() }
        dstIp.forEachIndexed { index, octet -> packet[16 + index] = octet.toByte() }
        putU16(packet, ihl, srcPort)
        putU16(packet, ihl + 2, dstPort)
        putU16(packet, ihl + 4, udpLength)
        System.arraycopy(payload, 0, packet, ihl + 8, payload.size)
        return packet
    }

    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun putU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    private fun pseudoHeaderOf(packet: ByteArray, udpLength: Int): ByteArray {
        val pseudo = ByteArray(12)
        System.arraycopy(packet, 12, pseudo, 0, 8) // src + dst from the packet itself
        pseudo[9] = packet[9]
        putU16(pseudo, 10, udpLength)
        return pseudo
    }

    /** One's-complement folded sum (not inverted): valid checksums fold to 0xFFFF. */
    private fun foldedSum(data: ByteArray, offset: Int, length: Int, pseudo: ByteArray? = null): Int {
        var sum = 0
        fun add(bytes: ByteArray, from: Int, len: Int) {
            var i = from
            val end = from + len
            while (i + 1 < end) {
                sum += ((bytes[i].toInt() and 0xFF) shl 8) or (bytes[i + 1].toInt() and 0xFF)
                i += 2
            }
            if (i < end) {
                sum += (bytes[i].toInt() and 0xFF) shl 8
            }
        }
        if (pseudo != null) {
            add(pseudo, 0, pseudo.size)
        }
        add(data, offset, length)
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum
    }
}
