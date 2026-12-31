package com.netpulse.debug.data

import com.netpulse.debug.packet.DnsPacketParser
import com.netpulse.debug.packet.DnsRecordType
import com.netpulse.debug.packet.IpChecksum
import com.netpulse.debug.packet.IpPacketParser
import com.netpulse.debug.packet.PacketDirection
import com.netpulse.debug.packet.TcpFlags
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class CaptureRepositoryTest {

    @Test
    fun `repository aggregates flows, parses HTTP, exports PCAP, and clears cleanly`() {
        val repo = CaptureRepository()

        val dnsPayload = DnsPacketParser.buildQuery("api.example.com", DnsRecordType.A, 0x0042)
        val rawDns = IpChecksum.buildIpv4UdpPacket("10.120.0.1", "8.8.8.8", 55000, 53, dnsPayload)
        repo.recordPacket(IpPacketParser.parse(rawDns)!!, PacketDirection.OUTBOUND, 1001, "TestApp", "com.test")

        val httpReq = "GET /health HTTP/1.1\r\nHost: api.example.com\r\n\r\n".toByteArray()
        val rawHttp = IpChecksum.buildIpv4TcpPacket(
            sourceIp = "10.120.0.1",
            destinationIp = "93.184.216.34",
            sourcePort = 40001,
            destinationPort = 80,
            sequenceNumber = 100L,
            acknowledgmentNumber = 200L,
            flags = TcpFlags(psh = true, ack = true),
            payload = httpReq
        )
        repo.recordPacket(IpPacketParser.parse(rawHttp)!!, PacketDirection.OUTBOUND, 1001, "TestApp", "com.test")

        assertEquals(2L, repo.stats.value.totalPackets)
        assertEquals(1L, repo.stats.value.dnsQueriesCount)
        assertEquals(2, repo.connections.value.size)

        val httpConn = repo.connections.value.first { it.key.remotePort == 80 }
        assertEquals("api.example.com", httpConn.domainOrHost)
        assertEquals("HTTP", httpConn.serviceTag)
        assertEquals("GET /health HTTP/1.1", httpConn.httpSummary)

        val pcapOut = ByteArrayOutputStream()
        val exported = repo.exportPcap(pcapOut)
        assertEquals(2, exported)
        assertTrue(pcapOut.size() > 24)

        repo.clear()
        assertEquals(0L, repo.stats.value.totalPackets)
        assertTrue(repo.connections.value.isEmpty())
        assertTrue(repo.packets.value.isEmpty())
    }
}
