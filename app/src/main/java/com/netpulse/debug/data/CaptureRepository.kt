package com.netpulse.debug.data

import com.netpulse.debug.packet.DnsMessage
import com.netpulse.debug.packet.DnsPacketParser
import com.netpulse.debug.packet.HttpPreviewInfo
import com.netpulse.debug.packet.HttpPreviewParser
import com.netpulse.debug.packet.PacketDirection
import com.netpulse.debug.packet.ParsedPacket
import com.netpulse.debug.packet.TlsClientHelloInfo
import com.netpulse.debug.packet.TlsClientHelloParser
import com.netpulse.debug.packet.TransportProtocol
import com.netpulse.debug.pcap.PcapRecordInput
import com.netpulse.debug.pcap.PcapWriter
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicLong

class CaptureRepository {

    private val packetIdSeq = AtomicLong(1L)
    private val lock = Any()

    private val packetBuffer = ArrayDeque<CapturedPacket>()
    private val connectionMap = LinkedHashMap<String, CapturedConnection>()
    private val dnsIpToDomain = LinkedHashMap<String, String>(256, 0.75f, true)

    private val _packets = MutableStateFlow<List<CapturedPacket>>(emptyList())
    val packets: StateFlow<List<CapturedPacket>> = _packets.asStateFlow()

    private val _connections = MutableStateFlow<List<CapturedConnection>>(emptyList())
    val connections: StateFlow<List<CapturedConnection>> = _connections.asStateFlow()

    private val _stats = MutableStateFlow(CaptureStats())
    val stats: StateFlow<CaptureStats> = _stats.asStateFlow()

    private val _settings = MutableStateFlow(CaptureSettings())
    val settings: StateFlow<CaptureSettings> = _settings.asStateFlow()

    private val _serviceError = MutableStateFlow<String?>(null)
    val serviceError: StateFlow<String?> = _serviceError.asStateFlow()

    fun updateSettings(transform: (CaptureSettings) -> CaptureSettings) {
        _settings.update(transform)
    }

    fun setCapturing(active: Boolean, error: String? = null) {
        _serviceError.value = error
        _stats.update { current ->
            current.copy(
                isCapturing = active,
                startedAtMs = if (active && current.startedAtMs == null) {
                    System.currentTimeMillis()
                } else if (!active) {
                    null
                } else {
                    current.startedAtMs
                }
            )
        }
    }

    fun clearError() {
        _serviceError.value = null
    }

    fun recordPacket(
        parsed: ParsedPacket,
        direction: PacketDirection,
        uid: Int = -1,
        appName: String = "System / Unknown",
        packageName: String? = null,
        timestampMicros: Long = System.currentTimeMillis() * 1000L
    ) {
        val nowMs = timestampMicros / 1000L
        val key = if (direction == PacketDirection.OUTBOUND) {
            ConnectionKey(
                protocol = parsed.protocol,
                localIp = parsed.sourceIp,
                localPort = parsed.sourcePort,
                remoteIp = parsed.destinationIp,
                remotePort = parsed.destinationPort
            )
        } else {
            ConnectionKey(
                protocol = parsed.protocol,
                localIp = parsed.destinationIp,
                localPort = parsed.destinationPort,
                remoteIp = parsed.sourceIp,
                remotePort = parsed.sourcePort
            )
        }

        val payload = if (_settings.value.capturePayloads) parsed.payload else ByteArray(0)
        val dnsInfo: DnsMessage? = if (
            (parsed.destinationPort == 53 || parsed.sourcePort == 53) &&
            payload.isNotEmpty()
        ) {
            DnsPacketParser.parse(payload)
        } else null

        val tlsInfo: TlsClientHelloInfo? = if (
            parsed.protocol == TransportProtocol.TCP &&
            direction == PacketDirection.OUTBOUND &&
            payload.isNotEmpty()
        ) {
            TlsClientHelloParser.parse(payload)
        } else null

        val httpInfo: HttpPreviewInfo? = if (
            parsed.protocol == TransportProtocol.TCP &&
            tlsInfo == null &&
            payload.isNotEmpty()
        ) {
            HttpPreviewParser.parse(payload)
        } else null

        val protocolLabel = when {
            dnsInfo != null -> "DNS"
            tlsInfo != null -> "TLS"
            httpInfo != null -> "HTTP"
            parsed.destinationPort == 443 || parsed.sourcePort == 443 ->
                if (parsed.protocol == TransportProtocol.UDP) "QUIC/UDP" else "HTTPS/TLS"
            parsed.destinationPort == 80 || parsed.sourcePort == 80 -> "HTTP"
            else -> parsed.protocol.label
        }

        val summary = buildPacketSummary(parsed, dnsInfo, tlsInfo, httpInfo)

        synchronized(lock) {
            // Cache DNS A/AAAA answers -> domain name so subsequent TCP/TLS flows resolve hostnames
            if (dnsInfo != null && dnsInfo.isResponse) {
                val queryName = dnsInfo.questions.firstOrNull()?.name
                for (ans in dnsInfo.answers) {
                    if (ans.value.isNotBlank() && (ans.type.name == "A" || ans.type.name == "AAAA")) {
                        dnsIpToDomain[ans.value] = queryName ?: ans.name
                    }
                }
                while (dnsIpToDomain.size > 512) {
                    val firstKey = dnsIpToDomain.keys.firstOrNull() ?: break
                    dnsIpToDomain.remove(firstKey)
                }
            }

            val existingConn = connectionMap[key.id]
            val resolvedDomain = tlsInfo?.sniHost
                ?: httpInfo?.host
                ?: dnsInfo?.questions?.firstOrNull()?.name
                ?: existingConn?.domainOrHost
                ?: dnsIpToDomain[key.remoteIp]

            val newConnState = deriveConnectionState(parsed, existingConn?.state)
            val serviceTag = when {
                dnsInfo != null -> "DNS"
                tlsInfo != null -> "TLS"
                httpInfo != null -> "HTTP"
                existingConn != null && existingConn.serviceTag != key.protocol.label -> existingConn.serviceTag
                else -> protocolLabel
            }

            val dnsSummary = dnsInfo?.let { msg ->
                val q = msg.questions.firstOrNull()?.let { "${it.type.name} ${it.name}" } ?: "DNS"
                if (msg.isResponse) {
                    val ans = msg.answers.firstOrNull()?.value ?: msg.rcodeLabel
                    "$q -> $ans"
                } else {
                    "Query $q"
                }
            } ?: existingConn?.dnsSummary

            val updatedConn = if (existingConn == null) {
                CapturedConnection(
                    id = key.id,
                    key = key,
                    uid = uid,
                    appName = appName,
                    packageName = packageName,
                    domainOrHost = resolvedDomain,
                    serviceTag = serviceTag,
                    alpn = tlsInfo?.alpnProtocols?.joinToString(", ")?.ifBlank { null },
                    httpSummary = httpInfo?.summaryLine,
                    dnsSummary = dnsSummary,
                    bytesSent = if (direction == PacketDirection.OUTBOUND) parsed.totalLength.toLong() else 0L,
                    bytesReceived = if (direction == PacketDirection.INBOUND) parsed.totalLength.toLong() else 0L,
                    packetCount = 1,
                    startedAtMs = nowMs,
                    updatedAtMs = nowMs,
                    state = newConnState
                )
            } else {
                existingConn.copy(
                    uid = if (existingConn.uid <= 0 && uid > 0) uid else existingConn.uid,
                    appName = if (existingConn.uid <= 0 && uid > 0) appName else existingConn.appName,
                    packageName = existingConn.packageName ?: packageName,
                    domainOrHost = resolvedDomain ?: existingConn.domainOrHost,
                    serviceTag = serviceTag,
                    alpn = tlsInfo?.alpnProtocols?.joinToString(", ")?.ifBlank { null } ?: existingConn.alpn,
                    httpSummary = httpInfo?.summaryLine ?: existingConn.httpSummary,
                    dnsSummary = dnsSummary,
                    bytesSent = existingConn.bytesSent +
                        if (direction == PacketDirection.OUTBOUND) parsed.totalLength.toLong() else 0L,
                    bytesReceived = existingConn.bytesReceived +
                        if (direction == PacketDirection.INBOUND) parsed.totalLength.toLong() else 0L,
                    packetCount = existingConn.packetCount + 1,
                    updatedAtMs = nowMs,
                    state = newConnState
                )
            }

            connectionMap.remove(key.id)
            connectionMap[key.id] = updatedConn
            while (connectionMap.size > 500) {
                val oldest = connectionMap.keys.firstOrNull() ?: break
                connectionMap.remove(oldest)
            }

            val captured = CapturedPacket(
                id = packetIdSeq.getAndIncrement(),
                connectionId = key.id,
                timestampMicros = timestampMicros,
                direction = direction,
                parsed = parsed,
                protocolLabel = protocolLabel,
                summary = summary,
                domainOrHost = updatedConn.domainOrHost,
                appName = updatedConn.appName,
                dnsInfo = dnsInfo,
                tlsInfo = tlsInfo,
                httpInfo = httpInfo
            )

            packetBuffer.addFirst(captured)
            val maxPackets = _settings.value.maxBufferedPackets.coerceIn(200, 10000)
            while (packetBuffer.size > maxPackets) {
                packetBuffer.removeLast()
            }

            _packets.value = packetBuffer.toList()
            _connections.value = connectionMap.values.reversed()

            val activeCount = connectionMap.values.count {
                it.state != ConnectionState.CLOSED && it.state != ConnectionState.RESET
            }
            _stats.update { stats ->
                stats.copy(
                    totalPackets = stats.totalPackets + 1,
                    totalBytesUp = stats.totalBytesUp +
                        if (direction == PacketDirection.OUTBOUND) parsed.totalLength.toLong() else 0L,
                    totalBytesDown = stats.totalBytesDown +
                        if (direction == PacketDirection.INBOUND) parsed.totalLength.toLong() else 0L,
                    activeConnections = activeCount,
                    dnsQueriesCount = stats.dnsQueriesCount +
                        if (dnsInfo != null && !dnsInfo.isResponse) 1L else 0L
                )
            }
        }
    }

    fun updateConnectionState(key: ConnectionKey, state: ConnectionState) {
        synchronized(lock) {
            val existing = connectionMap[key.id] ?: return
            connectionMap[key.id] = existing.copy(
                state = state,
                updatedAtMs = System.currentTimeMillis()
            )
            _connections.value = connectionMap.values.reversed()
            _stats.update { stats ->
                stats.copy(
                    activeConnections = connectionMap.values.count {
                        it.state != ConnectionState.CLOSED && it.state != ConnectionState.RESET
                    }
                )
            }
        }
    }

    fun clear() {
        synchronized(lock) {
            packetBuffer.clear()
            connectionMap.clear()
            _packets.value = emptyList()
            _connections.value = emptyList()
            _stats.update { current ->
                CaptureStats(
                    isCapturing = current.isCapturing,
                    startedAtMs = if (current.isCapturing) System.currentTimeMillis() else null
                )
            }
        }
    }

    fun exportPcap(output: OutputStream): Int {
        val records = synchronized(lock) {
            packetBuffer.reversed().map { pkt ->
                PcapRecordInput(
                    timestampMicros = pkt.timestampMicros,
                    rawIpPacket = pkt.parsed.rawBytes
                )
            }
        }
        PcapWriter.write(output, records)
        return records.size
    }

    private fun deriveConnectionState(
        parsed: ParsedPacket,
        previous: ConnectionState?
    ): ConnectionState {
        if (parsed.protocol != TransportProtocol.TCP) return ConnectionState.ACTIVE
        val flags = parsed.tcpFlags ?: return previous ?: ConnectionState.ACTIVE
        return when {
            flags.rst -> ConnectionState.RESET
            flags.fin -> ConnectionState.FIN_WAIT
            flags.syn && !flags.ack -> ConnectionState.SYN_SENT
            flags.syn && flags.ack -> ConnectionState.ESTABLISHED
            previous == ConnectionState.SYN_SENT && flags.ack -> ConnectionState.ESTABLISHED
            else -> previous ?: ConnectionState.ESTABLISHED
        }
    }

    private fun buildPacketSummary(
        parsed: ParsedPacket,
        dns: DnsMessage?,
        tls: TlsClientHelloInfo?,
        http: HttpPreviewInfo?
    ): String {
        if (dns != null) {
            val q = dns.questions.firstOrNull()
            val qDesc = if (q != null) "${q.type.name} ${q.name}" else "DNS"
            return if (dns.isResponse) {
                val firstAns = dns.answers.firstOrNull()?.value
                if (firstAns != null) "DNS Resp: $qDesc -> $firstAns"
                else "DNS Resp (${dns.rcodeLabel}): $qDesc"
            } else {
                "DNS Query: $qDesc"
            }
        }
        if (tls != null) {
            val sni = tls.sniHost ?: "unknown"
            val alpn = if (tls.alpnProtocols.isNotEmpty()) " [${tls.alpnProtocols.joinToString(",")}]" else ""
            return "${tls.tlsVersionHint} ClientHello SNI=$sni$alpn"
        }
        if (http != null) {
            return http.summaryLine
        }
        return when (parsed.protocol) {
            TransportProtocol.TCP -> {
                val flags = parsed.tcpFlags?.formatShort() ?: "TCP"
                "[$flags] Seq=${parsed.sequenceNumber} Len=${parsed.payloadLength}"
            }
            TransportProtocol.UDP -> "UDP Len=${parsed.payloadLength}"
            TransportProtocol.ICMP, TransportProtocol.ICMPV6 ->
                "ICMP type=${parsed.icmpType} code=${parsed.icmpCode} (${parsed.payloadLength}B)"
            TransportProtocol.OTHER -> "IP proto (${parsed.totalLength}B)"
        }
    }
}
