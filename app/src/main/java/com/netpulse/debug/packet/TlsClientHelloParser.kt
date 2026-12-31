package com.netpulse.debug.packet

object TlsClientHelloParser {

    fun parse(payload: ByteArray): TlsClientHelloInfo? {
        // TLS Record Header: ContentType(1)=0x16 (Handshake), Version(2), Length(2)
        if (payload.size < 43) return null
        if ((payload[0].toInt() and 0xFF) != 0x16) return null

        val recordVersionMajor = payload[1].toInt() and 0xFF
        val recordVersionMinor = payload[2].toInt() and 0xFF
        if (recordVersionMajor != 0x03) return null

        val recordLen = uint16(payload, 3)
        if (5 + recordLen > payload.size && payload.size < 50) return null

        // Handshake Header: HandshakeType(1)=0x01 (ClientHello), Length(3)
        if ((payload[5].toInt() and 0xFF) != 0x01) return null

        val clientVerMajor = payload[9].toInt() and 0xFF
        val clientVerMinor = payload[10].toInt() and 0xFF
        var pos = 11 + 32 // skip ClientRandom (32 bytes)
        if (pos >= payload.size) return null

        // Session ID
        val sessionIdLen = payload[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > payload.size) return null

        // Cipher Suites
        val cipherSuitesLen = uint16(payload, pos)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > payload.size) return null

        // Compression Methods
        val compressionLen = payload[pos].toInt() and 0xFF
        pos += 1 + compressionLen
        if (pos + 2 > payload.size) return null

        // Extensions
        val extensionsLen = uint16(payload, pos)
        pos += 2
        val extensionsEnd = (pos + extensionsLen).coerceAtMost(payload.size)

        var sniHost: String? = null
        val alpnList = mutableListOf<String>()
        var hasTls13SupportedVersions = false

        while (pos + 4 <= extensionsEnd) {
            val extType = uint16(payload, pos)
            val extLen = uint16(payload, pos + 2)
            pos += 4
            if (pos + extLen > extensionsEnd) break

            when (extType) {
                0x0000 -> { // server_name (SNI)
                    if (extLen >= 5) {
                        val listLen = uint16(payload, pos)
                        var sniPos = pos + 2
                        val sniEnd = (pos + 2 + listLen).coerceAtMost(pos + extLen)
                        while (sniPos + 3 <= sniEnd) {
                            val nameType = payload[sniPos].toInt() and 0xFF
                            val nameLen = uint16(payload, sniPos + 1)
                            sniPos += 3
                            if (sniPos + nameLen <= sniEnd && nameType == 0x00) {
                                sniHost = String(payload, sniPos, nameLen, Charsets.UTF_8)
                                break
                            }
                            sniPos += nameLen
                        }
                    }
                }
                0x0010 -> { // ALPN
                    if (extLen >= 3) {
                        val listLen = uint16(payload, pos)
                        var alpnPos = pos + 2
                        val alpnEnd = (pos + 2 + listLen).coerceAtMost(pos + extLen)
                        while (alpnPos < alpnEnd) {
                            val protoLen = payload[alpnPos].toInt() and 0xFF
                            alpnPos++
                            if (alpnPos + protoLen <= alpnEnd && protoLen > 0) {
                                alpnList += String(payload, alpnPos, protoLen, Charsets.UTF_8)
                            }
                            alpnPos += protoLen
                        }
                    }
                }
                0x002B -> { // supported_versions
                    var svPos = pos + 1
                    val svEnd = pos + extLen
                    while (svPos + 1 < svEnd) {
                        if ((payload[svPos].toInt() and 0xFF) == 0x03 &&
                            (payload[svPos + 1].toInt() and 0xFF) == 0x04
                        ) {
                            hasTls13SupportedVersions = true
                        }
                        svPos += 2
                    }
                }
            }
            pos += extLen
        }

        val versionHint = when {
            hasTls13SupportedVersions -> "TLS 1.3"
            clientVerMajor == 3 && clientVerMinor == 3 -> "TLS 1.2"
            clientVerMajor == 3 && clientVerMinor == 2 -> "TLS 1.1"
            recordVersionMajor == 3 && recordVersionMinor == 1 -> "TLS 1.0+"
            else -> "TLS"
        }

        return TlsClientHelloInfo(
            sniHost = sniHost,
            alpnProtocols = alpnList,
            tlsVersionHint = versionHint
        )
    }

    private fun uint16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
}
