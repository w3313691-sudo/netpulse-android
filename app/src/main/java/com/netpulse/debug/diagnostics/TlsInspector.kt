package com.netpulse.debug.diagnostics

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class CertificateChainEntry(
    val index: Int,
    val subject: String,
    val issuer: String,
    val serialHex: String,
    val validFrom: String,
    val validUntil: String,
    val daysRemaining: Long,
    val isExpired: Boolean,
    val signatureAlgorithm: String,
    val publicKeyInfo: String,
    val sha256Fingerprint: String,
    val subjectAlternativeNames: List<String>
)

data class TlsInspectionResult(
    val host: String,
    val port: Int,
    val resolvedIp: String? = null,
    val protocol: String? = null,
    val cipherSuite: String? = null,
    val negotiatedAlpn: String? = null,
    val handshakeLatencyMs: Long = 0L,
    val isTrustedBySystem: Boolean = false,
    val trustStatusMessage: String = "",
    val certificates: List<CertificateChainEntry> = emptyList(),
    val error: String? = null
)

object TlsInspector {

    suspend fun inspect(host: String, port: Int = 443, timeoutMs: Int = 6000): TlsInspectionResult =
        withContext(Dispatchers.IO) {
            val cleanHost = host.trim()
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore("/")
                .substringBefore(":")

            if (cleanHost.isEmpty()) {
                return@withContext TlsInspectionResult(
                    host = host,
                    port = port,
                    error = "Enter a valid hostname"
                )
            }

            val startNs = System.nanoTime()
            var capturedChain: Array<X509Certificate> = emptyArray()
            var trustVerified = false
            var trustMessage = "Unknown"

            val systemTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }
            val systemTm = systemTmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()

            val capturingTm = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
                override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
                    capturedChain = chain ?: emptyArray()
                    if (systemTm != null && !chain.isNullOrEmpty()) {
                        try {
                            systemTm.checkServerTrusted(chain, authType)
                            trustVerified = true
                            trustMessage = "Trusted by Android system CA store"
                        } catch (ex: Exception) {
                            trustVerified = false
                            trustMessage = "Untrusted: ${ex.message ?: ex.javaClass.simpleName}"
                        }
                    }
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }

            try {
                val sslContext = SSLContext.getInstance("TLS")
                sslContext.init(null, arrayOf(capturingTm), null)
                val socket = sslContext.socketFactory.createSocket() as SSLSocket
                socket.use { s ->
                    val params = s.sslParameters
                    params.serverNames = listOf(SNIHostName(cleanHost))
                    params.applicationProtocols = arrayOf("h2", "http/1.1")
                    s.sslParameters = params
                    s.soTimeout = timeoutMs
                    s.connect(InetSocketAddress(cleanHost, port), timeoutMs)
                    s.startHandshake()

                    val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                    val session = s.session
                    val peerCerts = capturedChain.ifEmpty {
                        session.peerCertificates.filterIsInstance<X509Certificate>().toTypedArray()
                    }
                    val entries = peerCerts.mapIndexed { index, cert -> cert.toEntry(index) }

                    TlsInspectionResult(
                        host = cleanHost,
                        port = port,
                        resolvedIp = s.inetAddress?.hostAddress,
                        protocol = session.protocol,
                        cipherSuite = session.cipherSuite,
                        negotiatedAlpn = runCatching { s.applicationProtocol }.getOrNull()?.ifBlank { null },
                        handshakeLatencyMs = elapsedMs,
                        isTrustedBySystem = trustVerified,
                        trustStatusMessage = trustMessage,
                        certificates = entries
                    )
                }
            } catch (ex: Exception) {
                val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
                TlsInspectionResult(
                    host = cleanHost,
                    port = port,
                    handshakeLatencyMs = elapsedMs,
                    error = ex.message ?: ex.javaClass.simpleName
                )
            }
        }

    private fun X509Certificate.toEntry(index: Int): CertificateChainEntry {
        val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm 'UTC'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val nowMs = System.currentTimeMillis()
        val daysRemaining = (notAfter.time - nowMs) / (1000L * 60 * 60 * 24)
        val sha256 = MessageDigest.getInstance("SHA-256")
            .digest(encoded)
            .joinToString(":") { "%02X".format(it.toInt() and 0xFF) }

        val pubKeyDesc = when (val pk = publicKey) {
            is RSAPublicKey -> "RSA ${pk.modulus.bitLength()} bit"
            is ECPublicKey -> "EC ${pk.params.order.bitLength()} bit"
            else -> pk.algorithm
        }

        val sans = runCatching {
            subjectAlternativeNames?.mapNotNull { entry ->
                if (entry.size >= 2) entry[1]?.toString() else null
            } ?: emptyList()
        }.getOrDefault(emptyList())

        return CertificateChainEntry(
            index = index,
            subject = subjectX500Principal.name,
            issuer = issuerX500Principal.name,
            serialHex = serialNumber.toString(16).uppercase(Locale.US),
            validFrom = dateFormat.format(Date(notBefore.time)),
            validUntil = dateFormat.format(Date(notAfter.time)),
            daysRemaining = daysRemaining,
            isExpired = notAfter.time < nowMs || notBefore.time > nowMs,
            signatureAlgorithm = sigAlgName,
            publicKeyInfo = pubKeyDesc,
            sha256Fingerprint = sha256,
            subjectAlternativeNames = sans
        )
    }
}
