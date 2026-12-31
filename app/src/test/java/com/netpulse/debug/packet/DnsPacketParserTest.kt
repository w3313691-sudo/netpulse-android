package com.netpulse.debug.packet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsPacketParserTest {

    @Test
    fun `buildQuery produces valid DNS wire query`() {
        val query = DnsPacketParser.buildQuery("api.github.com", DnsRecordType.AAAA, transactionId = 0x1234)
        val parsed = DnsPacketParser.parse(query)
        assertNotNull(parsed)
        parsed!!
        assertEquals(0x1234, parsed.transactionId)
        assertFalse(parsed.isResponse)
        assertTrue(parsed.recursionDesired)
        assertEquals(1, parsed.questions.size)
        assertEquals("api.github.com", parsed.questions[0].name)
        assertEquals(DnsRecordType.AAAA, parsed.questions[0].type)
    }

    @Test
    fun `parse compressed DNS A response`() {
        // Build response based on query for example.com with compressed pointer 0xC0 0x0C
        val out = ByteArrayOutputStream()
        // Header: txId=0xABCD, flags=0x8180 (response, RD, RA, NOERROR), QD=1, AN=1, NS=0, AR=0
        out.write(byteArrayOf(
            0xAB.toByte(), 0xCD.toByte(),
            0x81.toByte(), 0x80.toByte(),
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00
        ))
        // Question: example.com A IN (at offset 12 = 0x0C)
        out.write(byteArrayOf(
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0,
            0x00, 0x01, // A
            0x00, 0x01  // IN
        ))
        // Answer: pointer to offset 12 (0xC00C), type A, class IN, TTL 300, rdlen 4, 93.184.216.34
        out.write(byteArrayOf(
            0xC0.toByte(), 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x01, 0x2C, // TTL = 300
            0x00, 0x04,
            93, 184.toByte(), 216.toByte(), 34
        ))

        val parsed = DnsPacketParser.parse(out.toByteArray())
        assertNotNull(parsed)
        parsed!!
        assertTrue(parsed.isResponse)
        assertEquals(0, parsed.rcode)
        assertEquals("NOERROR", parsed.rcodeLabel)
        assertEquals(1, parsed.answers.size)
        assertEquals("example.com", parsed.answers[0].name)
        assertEquals(DnsRecordType.A, parsed.answers[0].type)
        assertEquals(300L, parsed.answers[0].ttlSeconds)
        assertEquals("93.184.216.34", parsed.answers[0].value)
    }
}
