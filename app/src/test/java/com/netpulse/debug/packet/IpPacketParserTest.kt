package com.netpulse.debug.packet

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IpPacketParserTest {

    @Test
    fun `build and parse IPv4 UDP packet with valid checksums`() {
        val payload = "hello-netpulse".toByteArray()
        val raw = IpChecksum.buildIpv4UdpPacket(
            sourceIp = "10.120.0.1",
            destinationIp = "8.8.8.8",
            sourcePort = 51234,
            destinationPort = 53,
            payload = payload
        )

        // IPv4 header checksum over the 20-byte header must verify to 0
        assertEquals(0, IpChecksum.calculateChecksum(raw, 0, 20))

        val parsed = IpPacketParser.parse(raw)
        assertNotNull(parsed)
        parsed!!
        assertEquals(IpVersion.IPV4, parsed.ipVersion)
        assertEquals(TransportProtocol.UDP, parsed.protocol)
        assertEquals("10.120.0.1", parsed.sourceIp)
        assertEquals("8.8.8.8", parsed.destinationIp)
        assertEquals(51234, parsed.sourcePort)
        assertEquals(53, parsed.destinationPort)
        assertEquals(payload.size, parsed.payloadLength)
        assertArrayEquals(payload, parsed.payload)
    }

    @Test
    fun `build and parse IPv4 TCP SYN and payload packets`() {
        val synRaw = IpChecksum.buildIpv4TcpPacket(
            sourceIp = "10.120.0.1",
            destinationIp = "1.1.1.1",
            sourcePort = 49000,
            destinationPort = 443,
            sequenceNumber = 123456L,
            acknowledgmentNumber = 0L,
            flags = TcpFlags(syn = true),
            mssOption = 1360
        )

        val parsedSyn = IpPacketParser.parse(synRaw)
        assertNotNull(parsedSyn)
        parsedSyn!!
        assertEquals(TransportProtocol.TCP, parsedSyn.protocol)
        assertEquals(49000, parsedSyn.sourcePort)
        assertEquals(443, parsedSyn.destinationPort)
        assertEquals(123456L, parsedSyn.sequenceNumber)
        assertEquals(24, parsedSyn.transportHeaderLength) // 20 + 4 byte MSS option
        assertTrue(parsedSyn.tcpFlags!!.syn)
        assertEquals(0, parsedSyn.payloadLength)

        val httpPayload = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray()
        val dataRaw = IpChecksum.buildIpv4TcpPacket(
            sourceIp = "10.120.0.1",
            destinationIp = "93.184.216.34",
            sourcePort = 49001,
            destinationPort = 80,
            sequenceNumber = 1001L,
            acknowledgmentNumber = 5001L,
            flags = TcpFlags(psh = true, ack = true),
            payload = httpPayload
        )
        val parsedData = IpPacketParser.parse(dataRaw)!!
        assertTrue(parsedData.tcpFlags!!.psh)
        assertTrue(parsedData.tcpFlags!!.ack)
        assertArrayEquals(httpPayload, parsedData.payload)
    }

    @Test
    fun `parse IPv6 TCP packet`() {
        val raw = ByteArray(60)
        raw[0] = 0x60 // version 6
        // payload length = 20 (TCP header)
        raw[4] = 0x00
        raw[5] = 0x14
        raw[6] = 6 // next header TCP
        raw[7] = 64 // hop limit
        // src ::1
        raw[23] = 1
        // dst ::2
        raw[39] = 2
        // TCP src port 8080, dst port 443
        raw[40] = 0x1F; raw[41] = 0x90.toByte()
        raw[42] = 0x01; raw[43] = 0xBB.toByte()
        raw[52] = 0x50 // data offset 5 (20 bytes)
        raw[53] = 0x02 // SYN

        val parsed = IpPacketParser.parse(raw)
        assertNotNull(parsed)
        parsed!!
        assertEquals(IpVersion.IPV6, parsed.ipVersion)
        assertEquals(TransportProtocol.TCP, parsed.protocol)
        assertEquals(8080, parsed.sourcePort)
        assertEquals(443, parsed.destinationPort)
        assertTrue(parsed.tcpFlags!!.syn)
    }
}
