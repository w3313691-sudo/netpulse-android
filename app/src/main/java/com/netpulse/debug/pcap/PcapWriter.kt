package com.netpulse.debug.pcap

import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class PcapRecordInput(
    val timestampMicros: Long,
    val rawIpPacket: ByteArray
)

object PcapWriter {

    private const val MAGIC_MICROSECOND_LE = 0xA1B2C3D4.toInt()
    private const val VERSION_MAJOR: Short = 2
    private const val VERSION_MINOR: Short = 4
    private const val SNAP_LEN = 65535
    const val LINKTYPE_RAW = 101 // Raw IPv4/IPv6 packets from Android TUN

    fun write(output: OutputStream, packets: List<PcapRecordInput>) {
        // 24-byte global libpcap header (little-endian)
        val globalHeader = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(MAGIC_MICROSECOND_LE)
            putShort(VERSION_MAJOR)
            putShort(VERSION_MINOR)
            putInt(0) // thiszone
            putInt(0) // sigfigs
            putInt(SNAP_LEN)
            putInt(LINKTYPE_RAW)
        }.array()
        output.write(globalHeader)

        val recHeaderBuf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        for (pkt in packets) {
            val raw = pkt.rawIpPacket
            val inclLen = raw.size.coerceAtMost(SNAP_LEN)
            val tsSec = (pkt.timestampMicros / 1_000_000L).toInt()
            val tsUsec = (pkt.timestampMicros % 1_000_000L).toInt().coerceAtLeast(0)

            recHeaderBuf.clear()
            recHeaderBuf.putInt(tsSec)
            recHeaderBuf.putInt(tsUsec)
            recHeaderBuf.putInt(inclLen)
            recHeaderBuf.putInt(raw.size)
            output.write(recHeaderBuf.array())
            output.write(raw, 0, inclLen)
        }
        output.flush()
    }
}

object HexDumpFormatter {

    fun format(bytes: ByteArray, maxBytes: Int = 4096): String {
        if (bytes.isEmpty()) return "(empty payload)"
        val limit = bytes.size.coerceAtMost(maxBytes)
        val sb = StringBuilder()
        var offset = 0
        while (offset < limit) {
            sb.append(String.format("%04X  ", offset))
            val rowEnd = minOf(offset + 16, limit)
            for (i in offset until offset + 16) {
                if (i < rowEnd) {
                    sb.append(String.format("%02X ", bytes[i].toInt() and 0xFF))
                } else {
                    sb.append("   ")
                }
                if (i == offset + 7) sb.append(' ')
            }
            sb.append(" |")
            for (i in offset until rowEnd) {
                val c = bytes[i].toInt() and 0xFF
                sb.append(if (c in 0x20..0x7E) c.toChar() else '.')
            }
            sb.append('|')
            if (rowEnd < limit) sb.append('\n')
            offset += 16
        }
        if (bytes.size > maxBytes) {
            sb.append("\n... (${bytes.size - maxBytes} more bytes truncated)")
        }
        return sb.toString()
    }
}
