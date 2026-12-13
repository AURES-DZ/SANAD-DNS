package com.sanad.dns.dns

import java.net.InetAddress

/**
 * Minimal IPv4/UDP codec for the DNS-only VPN.
 *
 * The VPN routes only the virtual DNS address, so every packet read from the
 * tunnel should be an unfragmented IPv4/UDP datagram. Anything else is
 * dropped instead of being echoed back into the tunnel.
 */
object DnsPacket {

    const val IP_PROTOCOL_UDP = 17
    const val DNS_PORT = 53

    private const val IPV4_HEADER_LENGTH = 20
    private const val UDP_HEADER_LENGTH = 8
    private const val IPV4_VERSION = 4
    private const val FLAG_MORE_FRAGMENTS = 0x2000
    private const val FRAGMENT_OFFSET_MASK = 0x1FFF

    data class UdpDnsQuery(
        val sourceAddress: ByteArray,
        val destinationAddress: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int,
        val payload: ByteArray
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is UdpDnsQuery) return false
            return sourceAddress.contentEquals(other.sourceAddress) &&
                destinationAddress.contentEquals(other.destinationAddress) &&
                sourcePort == other.sourcePort &&
                destinationPort == other.destinationPort &&
                payload.contentEquals(other.payload)
        }

        override fun hashCode(): Int {
            var result = sourceAddress.contentHashCode()
            result = 31 * result + destinationAddress.contentHashCode()
            result = 31 * result + sourcePort
            result = 31 * result + destinationPort
            result = 31 * result + payload.contentHashCode()
            return result
        }
    }

    /**
     * Parse an IPv4/UDP packet carrying DNS. Returns null for malformed,
     * fragmented, truncated, non-UDP, or non-DNS packets.
     */
    fun parseQuery(packet: ByteArray, length: Int = packet.size): UdpDnsQuery? {
        if (length < IPV4_HEADER_LENGTH + UDP_HEADER_LENGTH || packet.size < length) {
            return null
        }
        if ((packet[0].toInt() ushr 4) != IPV4_VERSION) {
            return null
        }

        val headerLength = (packet[0].toInt() and 0x0F) * 4
        if (headerLength < IPV4_HEADER_LENGTH || headerLength > length) {
            return null
        }

        val totalLength = u16(packet, 2)
        if (totalLength < headerLength + UDP_HEADER_LENGTH || totalLength > length) {
            return null
        }

        val flagsAndOffset = u16(packet, 6)
        if (flagsAndOffset and (FLAG_MORE_FRAGMENTS or FRAGMENT_OFFSET_MASK) != 0) {
            return null
        }

        if ((packet[9].toInt() and 0xFF) != IP_PROTOCOL_UDP) {
            return null
        }

        val sourcePort = u16(packet, headerLength)
        val destinationPort = u16(packet, headerLength + 2)
        val udpLength = u16(packet, headerLength + 4)
        if (udpLength < UDP_HEADER_LENGTH || headerLength + udpLength > totalLength) {
            return null
        }

        if (destinationPort != DNS_PORT) {
            return null
        }

        val payload = packet.copyOfRange(
            headerLength + UDP_HEADER_LENGTH,
            headerLength + udpLength
        )
        // A DNS message is at least a 12-byte header.
        if (payload.size < 12) {
            return null
        }

        return UdpDnsQuery(
            sourceAddress = packet.copyOfRange(12, 16),
            destinationAddress = packet.copyOfRange(16, 20),
            sourcePort = sourcePort,
            destinationPort = destinationPort,
            payload = payload
        )
    }

    /**
     * Build an IPv4/UDP reply that swaps the query endpoints and carries the
     * DNS response payload. IPv4 and UDP checksums are filled in.
     */
    fun buildReply(query: UdpDnsQuery, payload: ByteArray): ByteArray {
        val udpLength = UDP_HEADER_LENGTH + payload.size
        val totalLength = IPV4_HEADER_LENGTH + udpLength
        val packet = ByteArray(totalLength)

        packet[0] = 0x45
        packet[1] = 0
        u16(packet, 2, totalLength)
        u16(packet, 4, 0)
        // Don't fragment: replies are small and fragmentation is not supported.
        u16(packet, 6, 0x4000)
        packet[8] = 64
        packet[9] = IP_PROTOCOL_UDP.toByte()
        u16(packet, 10, 0)

        // Source is the DNS server the client sent to; destination is the client.
        System.arraycopy(query.destinationAddress, 0, packet, 12, 4)
        System.arraycopy(query.sourceAddress, 0, packet, 16, 4)

        u16(packet, 10, ipv4Checksum(packet))

        u16(packet, IPV4_HEADER_LENGTH, query.destinationPort)
        u16(packet, IPV4_HEADER_LENGTH + 2, query.sourcePort)
        u16(packet, IPV4_HEADER_LENGTH + 4, udpLength)
        u16(packet, IPV4_HEADER_LENGTH + 6, 0)
        System.arraycopy(payload, 0, packet, IPV4_HEADER_LENGTH + UDP_HEADER_LENGTH, payload.size)

        var udpChecksum = udpChecksum(packet, IPV4_HEADER_LENGTH, udpLength)
        if (udpChecksum == 0) {
            // RFC 768: a computed zero is transmitted as all ones.
            udpChecksum = 0xFFFF
        }
        u16(packet, IPV4_HEADER_LENGTH + 6, udpChecksum)

        return packet
    }

    /**
     * Build a minimal SERVFAIL reply for a query the engine could not answer.
     */
    fun buildServfail(queryPayload: ByteArray): ByteArray? {
        if (queryPayload.size < 12) return null
        val response = queryPayload.copyOf()
        // QR=1, RD preserved; RA=1 with SERVFAIL (rcode 2); no TC/AA/AD bits.
        response[2] = ((response[2].toInt() and 0x01) or 0x80).toByte()
        response[3] = 0x82.toByte()
        // ANCOUNT, NSCOUNT, ARCOUNT = 0 while keeping QDCOUNT.
        for (offset in 6..11) {
            response[offset] = 0
        }
        return response
    }

    fun ipv4Checksum(packet: ByteArray): Int {
        return checksum(packet, 0, IPV4_HEADER_LENGTH, 0)
    }

    private fun udpChecksum(packet: ByteArray, udpOffset: Int, udpLength: Int): Int {
        var sum = 0L
        // Pseudo-header: source, destination, zero, protocol, UDP length.
        sum += u16(packet, 12).toLong()
        sum += u16(packet, 14).toLong()
        sum += u16(packet, 16).toLong()
        sum += u16(packet, 18).toLong()
        sum += IP_PROTOCOL_UDP.toLong()
        sum += udpLength.toLong()

        var index = udpOffset
        val end = udpOffset + udpLength
        while (index + 1 < end) {
            sum += u16(packet, index).toLong()
            index += 2
        }
        if (index < end) {
            sum += (packet[index].toInt() and 0xFF) shl 8
        }
        return finishChecksum(sum)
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
        return finishChecksum(sum)
    }

    private fun finishChecksum(sum: Long): Int {
        var folded = sum
        while ((folded shr 16) != 0L) {
            folded = (folded and 0xFFFF) + (folded shr 16)
        }
        return folded.inv().toInt() and 0xFFFF
    }

    private fun u16(data: ByteArray, offset: Int): Int {
        return ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
    }

    private fun u16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }

    fun addressBytes(address: String): ByteArray = InetAddress.getByName(address).address
}
