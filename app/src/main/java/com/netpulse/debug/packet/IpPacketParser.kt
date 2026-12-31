package com.netpulse.debug.packet

import java.net.InetAddress

object IpPacketParser {

    fun parse(raw: ByteArray, length: Int = raw.size): ParsedPacket? {
        if (length < 1 || length > raw.size) return null
        val version = (raw[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(raw, length)
            6 -> parseIpv6(raw, length)
            else -> null
        }
    }

    private fun parseIpv4(raw: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        val ihl = (raw[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null

        val ipTotalLength = uint16(raw, 2).coerceAtMost(length)
        if (ipTotalLength < ihl) return null

        val ttl = raw[8].toInt() and 0xFF
        val protoNum = raw[9].toInt() and 0xFF
        val protocol = TransportProtocol.fromIpNumber(protoNum)
        val srcIp = formatIpv4(raw, 12)
        val dstIp = formatIpv4(raw, 16)

        return parseTransport(
            ipVersion = IpVersion.IPV4,
            protocol = protocol,
            srcIp = srcIp,
            dstIp = dstIp,
            ipHeaderLength = ihl,
            totalLength = ipTotalLength,
            ttlOrHopLimit = ttl,
            raw = raw.copyOf(ipTotalLength)
        )
    }

    private fun parseIpv6(raw: ByteArray, length: Int): ParsedPacket? {
        if (length < 40) return null
        val payloadLen = uint16(raw, 4)
        val ipHeaderLength = 40
        val totalLength = minOf(length, ipHeaderLength + payloadLen)
        val nextHeader = raw[6].toInt() and 0xFF
        val hopLimit = raw[7].toInt() and 0xFF
        val srcIp = InetAddress.getByAddress(raw.copyOfRange(8, 24)).hostAddress ?: "::"
        val dstIp = InetAddress.getByAddress(raw.copyOfRange(24, 40)).hostAddress ?: "::"
        val protocol = TransportProtocol.fromIpNumber(nextHeader)

        return parseTransport(
            ipVersion = IpVersion.IPV6,
            protocol = protocol,
            srcIp = srcIp,
            dstIp = dstIp,
            ipHeaderLength = ipHeaderLength,
            totalLength = totalLength,
            ttlOrHopLimit = hopLimit,
            raw = raw.copyOf(totalLength)
        )
    }

    private fun parseTransport(
        ipVersion: IpVersion,
        protocol: TransportProtocol,
        srcIp: String,
        dstIp: String,
        ipHeaderLength: Int,
        totalLength: Int,
        ttlOrHopLimit: Int,
        raw: ByteArray
    ): ParsedPacket? {
        val remaining = totalLength - ipHeaderLength
        return when (protocol) {
            TransportProtocol.TCP -> {
                if (remaining < 20) return null
                val srcPort = uint16(raw, ipHeaderLength)
                val dstPort = uint16(raw, ipHeaderLength + 2)
                val seq = uint32(raw, ipHeaderLength + 4)
                val ack = uint32(raw, ipHeaderLength + 8)
                val dataOffset = ((raw[ipHeaderLength + 12].toInt() ushr 4) and 0x0F) * 4
                val tcpHeaderLen = dataOffset.coerceAtLeast(20).coerceAtMost(remaining)
                val flags = TcpFlags.fromBitmask(raw[ipHeaderLength + 13].toInt() and 0xFF)
                val window = uint16(raw, ipHeaderLength + 14)
                val payloadOffset = ipHeaderLength + tcpHeaderLen
                val payloadLength = (totalLength - payloadOffset).coerceAtLeast(0)

                ParsedPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    sourceIp = srcIp,
                    destinationIp = dstIp,
                    sourcePort = srcPort,
                    destinationPort = dstPort,
                    totalLength = totalLength,
                    ipHeaderLength = ipHeaderLength,
                    transportHeaderLength = tcpHeaderLen,
                    ttlOrHopLimit = ttlOrHopLimit,
                    tcpFlags = flags,
                    sequenceNumber = seq,
                    acknowledgmentNumber = ack,
                    windowSize = window,
                    payloadOffset = payloadOffset,
                    payloadLength = payloadLength,
                    rawBytes = raw
                )
            }

            TransportProtocol.UDP -> {
                if (remaining < 8) return null
                val srcPort = uint16(raw, ipHeaderLength)
                val dstPort = uint16(raw, ipHeaderLength + 2)
                val udpLen = uint16(raw, ipHeaderLength + 4).coerceAtLeast(8).coerceAtMost(remaining)
                val payloadOffset = ipHeaderLength + 8
                val payloadLength = (udpLen - 8).coerceAtLeast(0)

                ParsedPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    sourceIp = srcIp,
                    destinationIp = dstIp,
                    sourcePort = srcPort,
                    destinationPort = dstPort,
                    totalLength = totalLength,
                    ipHeaderLength = ipHeaderLength,
                    transportHeaderLength = 8,
                    ttlOrHopLimit = ttlOrHopLimit,
                    payloadOffset = payloadOffset,
                    payloadLength = payloadLength,
                    rawBytes = raw
                )
            }

            TransportProtocol.ICMP, TransportProtocol.ICMPV6 -> {
                if (remaining < 4) return null
                val icmpType = raw[ipHeaderLength].toInt() and 0xFF
                val icmpCode = raw[ipHeaderLength + 1].toInt() and 0xFF
                val headerLen = 8.coerceAtMost(remaining)
                val payloadOffset = ipHeaderLength + headerLen
                val payloadLength = (totalLength - payloadOffset).coerceAtLeast(0)

                ParsedPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    sourceIp = srcIp,
                    destinationIp = dstIp,
                    sourcePort = 0,
                    destinationPort = 0,
                    totalLength = totalLength,
                    ipHeaderLength = ipHeaderLength,
                    transportHeaderLength = headerLen,
                    ttlOrHopLimit = ttlOrHopLimit,
                    icmpType = icmpType,
                    icmpCode = icmpCode,
                    payloadOffset = payloadOffset,
                    payloadLength = payloadLength,
                    rawBytes = raw
                )
            }

            TransportProtocol.OTHER -> {
                ParsedPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    sourceIp = srcIp,
                    destinationIp = dstIp,
                    sourcePort = 0,
                    destinationPort = 0,
                    totalLength = totalLength,
                    ipHeaderLength = ipHeaderLength,
                    transportHeaderLength = 0,
                    ttlOrHopLimit = ttlOrHopLimit,
                    payloadOffset = ipHeaderLength,
                    payloadLength = remaining.coerceAtLeast(0),
                    rawBytes = raw
                )
            }
        }
    }

    private fun formatIpv4(buf: ByteArray, offset: Int): String =
        "${buf[offset].toInt() and 0xFF}." +
            "${buf[offset + 1].toInt() and 0xFF}." +
            "${buf[offset + 2].toInt() and 0xFF}." +
            "${buf[offset + 3].toInt() and 0xFF}"

    private fun uint16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun uint32(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
}
