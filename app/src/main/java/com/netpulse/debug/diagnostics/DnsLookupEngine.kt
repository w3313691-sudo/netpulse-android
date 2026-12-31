package com.netpulse.debug.diagnostics

import com.netpulse.debug.packet.DnsMessage
import com.netpulse.debug.packet.DnsPacketParser
import com.netpulse.debug.packet.DnsRecordType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

data class DnsLookupResult(
    val domain: String,
    val resolver: String,
    val recordType: DnsRecordType,
    val latencyMs: Long,
    val usedTcpFallback: Boolean = false,
    val message: DnsMessage? = null,
    val error: String? = null
)

object DnsLookupEngine {

    suspend fun lookup(
        domain: String,
        recordType: DnsRecordType,
        resolverIp: String = "8.8.8.8",
        timeoutMs: Int = 4000
    ): DnsLookupResult = withContext(Dispatchers.IO) {
        val cleanDomain = domain.trim()
        if (cleanDomain.isEmpty()) {
            return@withContext DnsLookupResult(
                domain = domain,
                resolver = resolverIp,
                recordType = recordType,
                latencyMs = 0L,
                error = "Please enter a domain name"
            )
        }

        val queryBytes = DnsPacketParser.buildQuery(cleanDomain, recordType)
        val startNs = System.nanoTime()

        try {
            val resolverAddr = InetAddress.getByName(resolverIp.trim().ifEmpty { "8.8.8.8" })
            val udpResponse = queryUdp(resolverAddr, queryBytes, timeoutMs)
            var parsed = DnsPacketParser.parse(udpResponse)
            var usedTcp = false

            if (parsed?.isTruncated == true) {
                val tcpResponse = queryTcp(resolverAddr, queryBytes, timeoutMs)
                parsed = DnsPacketParser.parse(tcpResponse) ?: parsed
                usedTcp = true
            }

            val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
            if (parsed == null) {
                DnsLookupResult(
                    domain = cleanDomain,
                    resolver = resolverIp,
                    recordType = recordType,
                    latencyMs = elapsedMs,
                    error = "Failed to parse DNS response"
                )
            } else {
                DnsLookupResult(
                    domain = cleanDomain,
                    resolver = resolverIp,
                    recordType = recordType,
                    latencyMs = elapsedMs,
                    usedTcpFallback = usedTcp,
                    message = parsed
                )
            }
        } catch (ex: Exception) {
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            DnsLookupResult(
                domain = cleanDomain,
                resolver = resolverIp,
                recordType = recordType,
                latencyMs = elapsedMs,
                error = ex.message ?: ex.javaClass.simpleName
            )
        }
    }

    private fun queryUdp(addr: InetAddress, query: ByteArray, timeoutMs: Int): ByteArray {
        DatagramSocket().use { socket ->
            socket.soTimeout = timeoutMs
            val sendPacket = DatagramPacket(query, query.size, addr, 53)
            socket.send(sendPacket)

            val recvBuf = ByteArray(4096)
            val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(recvPacket)
            return recvBuf.copyOf(recvPacket.length)
        }
    }

    private fun queryTcp(addr: InetAddress, query: ByteArray, timeoutMs: Int): ByteArray {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(addr, 53), timeoutMs)
            socket.soTimeout = timeoutMs
            val out = DataOutputStream(socket.getOutputStream())
            out.writeShort(query.size)
            out.write(query)
            out.flush()

            val input = DataInputStream(socket.getInputStream())
            val len = input.readUnsignedShort()
            val buf = ByteArray(len)
            input.readFully(buf)
            return buf
        }
    }
}
