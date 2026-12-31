package com.netpulse.debug.packet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class TlsClientHelloParserTest {

    @Test
    fun `extract SNI, ALPN, and TLS 1_3 version from ClientHello`() {
        val host = "debug.example.com".toByteArray(Charsets.UTF_8)

        // Extension 0x0000: SNI
        val sniExt = ByteArrayOutputStream().apply {
            write(0x00); write(0x00) // type = server_name
            val listLen = 3 + host.size
            val extLen = 2 + listLen
            write(extLen shr 8); write(extLen and 0xFF)
            write(listLen shr 8); write(listLen and 0xFF)
            write(0x00) // host_name
            write(host.size shr 8); write(host.size and 0xFF)
            write(host)
        }.toByteArray()

        // Extension 0x0010: ALPN ("h2", "http/1.1")
        val alpnExt = ByteArrayOutputStream().apply {
            val h2 = "h2".toByteArray()
            val h1 = "http/1.1".toByteArray()
            val listLen = 1 + h2.size + 1 + h1.size
            val extLen = 2 + listLen
            write(0x00); write(0x10)
            write(extLen shr 8); write(extLen and 0xFF)
            write(listLen shr 8); write(listLen and 0xFF)
            write(h2.size); write(h2)
            write(h1.size); write(h1)
        }.toByteArray()

        // Extension 0x002B: supported_versions (TLS 1.3 = 0x0304)
        val svExt = byteArrayOf(
            0x00, 0x2B,
            0x00, 0x03, // extLen
            0x02,       // listLen
            0x03, 0x04  // TLS 1.3
        )

        val allExtensions = sniExt + alpnExt + svExt
        val handshakeBody = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // client_version TLS 1.2
            write(ByteArray(32))     // random
            write(0x00)              // session_id_len = 0
            write(0x00); write(0x02) // cipher_suites_len = 2
            write(0x13); write(0x01) // TLS_AES_128_GCM_SHA256
            write(0x01); write(0x00) // compression_methods = [0]
            write(allExtensions.size shr 8); write(allExtensions.size and 0xFF)
            write(allExtensions)
        }.toByteArray()

        val record = ByteArrayOutputStream().apply {
            val handshakeLen = handshakeBody.size
            val recordLen = 4 + handshakeLen
            write(0x16) // Handshake
            write(0x03); write(0x01)
            write(recordLen shr 8); write(recordLen and 0xFF)
            write(0x01) // ClientHello
            write((handshakeLen ushr 16) and 0xFF)
            write((handshakeLen ushr 8) and 0xFF)
            write(handshakeLen and 0xFF)
            write(handshakeBody)
        }.toByteArray()

        val info = TlsClientHelloParser.parse(record)
        assertNotNull(info)
        info!!
        assertEquals("debug.example.com", info.sniHost)
        assertEquals(listOf("h2", "http/1.1"), info.alpnProtocols)
        assertEquals("TLS 1.3", info.tlsVersionHint)
    }
}
