package com.sanad.dns.dns

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class DnsPacketTest {

    private val clientIp = byteArrayOf(10, 0, 0, 1)
    private val dnsIp = byteArrayOf(10, 0, 0, 2)

    private fun dnsQueryPayload(): ByteArray {
        val question = byteArrayOf(
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
            'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0, 0, 1, 0, 1
        )
        val header = byteArrayOf(
            0x12, 0x34, // id
            0x01, 0x00, // RD
            0, 1, // QDCOUNT
            0, 0, 0, 0, 0, 0 // AN/NS/AR
        )
        return header + question
    }

    private fun buildPacket(
        payload: ByteArray,
        protocol: Int = DnsPacket.IP_PROTOCOL_UDP,
        flags: Int = 0x4000,
        destinationPort: Int = DnsPacket.DNS_PORT,
        sourcePort: Int = 40_000
    ): ByteArray {
        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength
        val packet = ByteArray(totalLength)
        packet[0] = 0x45
        setU16(packet, 2, totalLength)
        setU16(packet, 4, 1)
        setU16(packet, 6, flags)
        packet[8] = 64
        packet[9] = protocol.toByte()
        setU16(packet, 10, 0)
        System.arraycopy(clientIp, 0, packet, 12, 4)
        System.arraycopy(dnsIp, 0, packet, 16, 4)
        setU16(packet, 10, ipChecksum(packet))
        setU16(packet, 20, sourcePort)
        setU16(packet, 22, destinationPort)
        setU16(packet, 24, udpLength)
        setU16(packet, 26, 0)
        System.arraycopy(payload, 0, packet, 28, payload.size)
        return packet
    }

    @Test
    fun parses_valid_dns_query() {
        val payload = dnsQueryPayload()
        val query = DnsPacket.parseQuery(buildPacket(payload))

        assertNotNull(query)
        assertArrayEquals(clientIp, query!!.sourceAddress)
        assertArrayEquals(dnsIp, query.destinationAddress)
        assertEquals(40_000, query.sourcePort)
        assertEquals(53, query.destinationPort)
        assertArrayEquals(payload, query.payload)
    }

    @Test
    fun rejects_truncated_packet() {
        val packet = buildPacket(dnsQueryPayload())
        assertNull(DnsPacket.parseQuery(packet.copyOf(15)))
        assertNull(DnsPacket.parseQuery(packet, packet.size - 1))
        assertNull(DnsPacket.parseQuery(ByteArray(0)))
    }

    @Test
    fun rejects_non_udp_packet() {
        val packet = buildPacket(dnsQueryPayload(), protocol = 6)
        assertNull(DnsPacket.parseQuery(packet))
    }

    @Test
    fun rejects_fragmented_packet() {
        val moreFragments = buildPacket(dnsQueryPayload(), flags = 0x2000)
        assertNull(DnsPacket.parseQuery(moreFragments))

        val offset = buildPacket(dnsQueryPayload(), flags = 0x0001)
        assertNull(DnsPacket.parseQuery(offset))
    }

    @Test
    fun rejects_non_dns_port() {
        val packet = buildPacket(dnsQueryPayload(), destinationPort = 443)
        assertNull(DnsPacket.parseQuery(packet))
    }

    @Test
    fun builds_valid_udp_checksum() {
        val query = DnsPacket.parseQuery(buildPacket(dnsQueryPayload()))!!
        val reply = DnsPacket.buildReply(query, dnsQueryPayload())

        assertEquals(0, ipChecksum(reply))
        assertEquals(
            "UDP checksum must cover pseudo-header, header and payload",
            0,
            udpChecksumIncludingField(reply)
        )
    }

    @Test
    fun swaps_endpoints_in_reply() {
        val query = DnsPacket.parseQuery(buildPacket(dnsQueryPayload()))!!
        val reply = DnsPacket.buildReply(query, dnsQueryPayload())

        assertArrayEquals(dnsIp, reply.copyOfRange(12, 16))
        assertArrayEquals(clientIp, reply.copyOfRange(16, 20))
        assertEquals(53, u16(reply, 20))
        assertEquals(40_000, u16(reply, 22))
    }

    @Test
    fun builds_servfail_response() {
        val queryPayload = dnsQueryPayload()
        val response = DnsPacket.buildServfail(queryPayload)

        assertNotNull(response)
        val body = response!!
        assertEquals(0x12, body[0].toInt() and 0xFF)
        assertEquals(0x34, body[1].toInt() and 0xFF)
        assertEquals(0x80, body[2].toInt() and 0x80)
        assertEquals(0x02, body[3].toInt() and 0x0F)
        assertEquals(1, u16(body, 4))
        assertEquals(0, u16(body, 6))
    }

    private fun ipChecksum(packet: ByteArray): Int = checksum(packet, 0, 20, 0)

    private fun udpChecksumIncludingField(packet: ByteArray): Int {
        var sum = 0L
        sum += u16(packet, 12).toLong()
        sum += u16(packet, 14).toLong()
        sum += u16(packet, 16).toLong()
        sum += u16(packet, 18).toLong()
        sum += DnsPacket.IP_PROTOCOL_UDP.toLong()
        sum += u16(packet, 24).toLong()
        var index = 20
        while (index + 1 < packet.size) {
            sum += u16(packet, index).toLong()
            index += 2
        }
        if (index < packet.size) {
            sum += (packet[index].toInt() and 0xFF) shl 8
        }
        while ((sum shr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int, initial: Long): Int {
        var sum = initial
        var index = offset
        val end = offset + length
        while (index + 1 < end) {
            sum += u16(data, index).toLong()
            index += 2
        }
        if (index < end) {
            sum += (data[index].toInt() and 0xFF) shl 8
        }
        while ((sum shr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun setU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }
}
