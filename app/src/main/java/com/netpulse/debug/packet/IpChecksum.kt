package com.netpulse.debug.packet

import java.net.Inet4Address
import java.net.InetAddress

object IpChecksum {

    fun calculateChecksum(data: ByteArray, offset: Int = 0, length: Int = data.size - offset): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun calculateIpv4TransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        transportSegment: ByteArray,
        segmentOffset: Int = 0,
        segmentLength: Int = transportSegment.size - segmentOffset
    ): Int {
        var sum = 0L
        // Pseudo-header: src (4), dst (4), zero + protocol (2), length (2)
        for (i in 0 until 4 step 2) {
            sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
            sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
        }
        sum += (protocol and 0xFF)
        sum += (segmentLength and 0xFFFF)

        var i = segmentOffset
        val end = segmentOffset + segmentLength
        while (i + 1 < end) {
            val word = ((transportSegment[i].toInt() and 0xFF) shl 8) or
                (transportSegment[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) {
            sum += (transportSegment[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        val checksum = (sum.inv() and 0xFFFF).toInt()
        // For UDP, 0x0000 means no checksum; RFC 768 requires 0xFFFF when computed checksum is 0.
        return if (protocol == TransportProtocol.UDP.ipNumber && checksum == 0) 0xFFFF else checksum
    }

    fun buildIpv4UdpPacket(
        sourceIp: String,
        destinationIp: String,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray,
        ttl: Int = 64,
        identification: Int = 0
    ): ByteArray {
        val srcBytes = (InetAddress.getByName(sourceIp) as Inet4Address).address
        val dstBytes = (InetAddress.getByName(destinationIp) as Inet4Address).address
        val ipHeaderLen = 20
        val udpLen = 8 + payload.size
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)

        writeIpv4Header(packet, totalLen, identification, ttl, TransportProtocol.UDP.ipNumber, srcBytes, dstBytes)

        // UDP header
        packet[20] = ((sourcePort ushr 8) and 0xFF).toByte()
        packet[21] = (sourcePort and 0xFF).toByte()
        packet[22] = ((destinationPort ushr 8) and 0xFF).toByte()
        packet[23] = (destinationPort and 0xFF).toByte()
        packet[24] = ((udpLen ushr 8) and 0xFF).toByte()
        packet[25] = (udpLen and 0xFF).toByte()
        packet[26] = 0
        packet[27] = 0

        System.arraycopy(payload, 0, packet, 28, payload.size)

        val udpChecksum = calculateIpv4TransportChecksum(
            srcBytes, dstBytes, TransportProtocol.UDP.ipNumber, packet, 20, udpLen
        )
        packet[26] = ((udpChecksum ushr 8) and 0xFF).toByte()
        packet[27] = (udpChecksum and 0xFF).toByte()

        return packet
    }

    fun buildIpv4TcpPacket(
        sourceIp: String,
        destinationIp: String,
        sourcePort: Int,
        destinationPort: Int,
        sequenceNumber: Long,
        acknowledgmentNumber: Long,
        flags: TcpFlags,
        windowSize: Int = 65535,
        payload: ByteArray = ByteArray(0),
        mssOption: Int? = null,
        ttl: Int = 64,
        identification: Int = 0
    ): ByteArray {
        val srcBytes = (InetAddress.getByName(sourceIp) as Inet4Address).address
        val dstBytes = (InetAddress.getByName(destinationIp) as Inet4Address).address
        val ipHeaderLen = 20
        val tcpOptionsLen = if (mssOption != null) 4 else 0
        val tcpHeaderLen = 20 + tcpOptionsLen
        val totalLen = ipHeaderLen + tcpHeaderLen + payload.size
        val packet = ByteArray(totalLen)

        writeIpv4Header(packet, totalLen, identification, ttl, TransportProtocol.TCP.ipNumber, srcBytes, dstBytes)

        val off = ipHeaderLen
        packet[off] = ((sourcePort ushr 8) and 0xFF).toByte()
        packet[off + 1] = (sourcePort and 0xFF).toByte()
        packet[off + 2] = ((destinationPort ushr 8) and 0xFF).toByte()
        packet[off + 3] = (destinationPort and 0xFF).toByte()

        writeUint32(packet, off + 4, sequenceNumber)
        writeUint32(packet, off + 8, acknowledgmentNumber)

        val dataOffsetWords = tcpHeaderLen / 4
        packet[off + 12] = ((dataOffsetWords shl 4) and 0xF0).toByte()
        packet[off + 13] = (flags.toBitmask() and 0xFF).toByte()
        packet[off + 14] = ((windowSize ushr 8) and 0xFF).toByte()
        packet[off + 15] = (windowSize and 0xFF).toByte()
        packet[off + 16] = 0
        packet[off + 17] = 0
        packet[off + 18] = 0
        packet[off + 19] = 0

        if (mssOption != null) {
            packet[off + 20] = 0x02 // Kind: MSS
            packet[off + 21] = 0x04 // Length: 4
            packet[off + 22] = ((mssOption ushr 8) and 0xFF).toByte()
            packet[off + 23] = (mssOption and 0xFF).toByte()
        }

        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, packet, off + tcpHeaderLen, payload.size)
        }

        val tcpLen = tcpHeaderLen + payload.size
        val tcpChecksum = calculateIpv4TransportChecksum(
            srcBytes, dstBytes, TransportProtocol.TCP.ipNumber, packet, off, tcpLen
        )
        packet[off + 16] = ((tcpChecksum ushr 8) and 0xFF).toByte()
        packet[off + 17] = (tcpChecksum and 0xFF).toByte()

        return packet
    }

    private fun writeIpv4Header(
        packet: ByteArray,
        totalLen: Int,
        identification: Int,
        ttl: Int,
        protocol: Int,
        srcBytes: ByteArray,
        dstBytes: ByteArray
    ) {
        packet[0] = 0x45.toByte() // Version 4, IHL 5 (20 bytes)
        packet[1] = 0x00
        packet[2] = ((totalLen ushr 8) and 0xFF).toByte()
        packet[3] = (totalLen and 0xFF).toByte()
        packet[4] = ((identification ushr 8) and 0xFF).toByte()
        packet[5] = (identification and 0xFF).toByte()
        packet[6] = 0x40.toByte() // Don't fragment
        packet[7] = 0x00
        packet[8] = (ttl and 0xFF).toByte()
        packet[9] = (protocol and 0xFF).toByte()
        packet[10] = 0x00
        packet[11] = 0x00
        System.arraycopy(srcBytes, 0, packet, 12, 4)
        System.arraycopy(dstBytes, 0, packet, 16, 4)

        val ipChecksum = calculateChecksum(packet, 0, 20)
        packet[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        packet[11] = (ipChecksum and 0xFF).toByte()
    }

    private fun writeUint32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }
}
