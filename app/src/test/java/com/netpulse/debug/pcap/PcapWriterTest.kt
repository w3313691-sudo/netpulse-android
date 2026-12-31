package com.netpulse.debug.pcap

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PcapWriterTest {

    @Test
    fun `write produces valid libpcap header and records with LINKTYPE_RAW`() {
        val pkt1 = byteArrayOf(0x45, 0x00, 0x00, 0x1C, 1, 2, 3, 4)
        val pkt2 = byteArrayOf(0x45, 0x00, 0x00, 0x20, 5, 6, 7, 8, 9, 10)

        val baos = ByteArrayOutputStream()
        PcapWriter.write(
            baos,
            listOf(
                PcapRecordInput(timestampMicros = 1_700_000_000_123456L, rawIpPacket = pkt1),
                PcapRecordInput(timestampMicros = 1_700_000_001_654321L, rawIpPacket = pkt2)
            )
        )

        val bytes = baos.toByteArray()
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)

        // 24-byte global header
        assertEquals(0xA1B2C3D4.toInt(), buf.int)
        assertEquals(2.toShort(), buf.short)
        assertEquals(4.toShort(), buf.short)
        assertEquals(0, buf.int) // thiszone
        assertEquals(0, buf.int) // sigfigs
        assertEquals(65535, buf.int) // snaplen
        assertEquals(PcapWriter.LINKTYPE_RAW, buf.int)

        // Record 1
        assertEquals(1_700_000_000, buf.int)
        assertEquals(123456, buf.int)
        assertEquals(pkt1.size, buf.int)
        assertEquals(pkt1.size, buf.int)
        val readPkt1 = ByteArray(pkt1.size)
        buf.get(readPkt1)
        assertArrayEquals(pkt1, readPkt1)

        // Record 2
        assertEquals(1_700_000_001, buf.int)
        assertEquals(654321, buf.int)
        assertEquals(pkt2.size, buf.int)
        assertEquals(pkt2.size, buf.int)
        val readPkt2 = ByteArray(pkt2.size)
        buf.get(readPkt2)
        assertArrayEquals(pkt2, readPkt2)
        assertEquals(bytes.size, buf.position())
    }

    @Test
    fun `hex dump formatter renders offset, hex, and ASCII`() {
        val dump = HexDumpFormatter.format("GET / HTTP/1.1\r\n".toByteArray())
        assertTrue(dump.startsWith("0000  "))
        assertTrue(dump.contains("|GET / HTTP/1.1..|"))
    }
}
