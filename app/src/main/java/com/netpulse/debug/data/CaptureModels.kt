package com.netpulse.debug.data

import com.netpulse.debug.packet.DnsMessage
import com.netpulse.debug.packet.HttpPreviewInfo
import com.netpulse.debug.packet.PacketDirection
import com.netpulse.debug.packet.ParsedPacket
import com.netpulse.debug.packet.TlsClientHelloInfo
import com.netpulse.debug.packet.TransportProtocol

data class ConnectionKey(
    val protocol: TransportProtocol,
    val localIp: String,
    val localPort: Int,
    val remoteIp: String,
    val remotePort: Int
) {
    val id: String
        get() = "${protocol.label}|$localIp:$localPort->$remoteIp:$remotePort"
}

enum class ConnectionState(val label: String) {
    SYN_SENT("SYN"),
    ESTABLISHED("ESTABLISHED"),
    ACTIVE("ACTIVE"),
    FIN_WAIT("CLOSING"),
    CLOSED("CLOSED"),
    RESET("RESET")
}

data class CapturedConnection(
    val id: String,
    val key: ConnectionKey,
    val uid: Int = -1,
    val appName: String = "System / Unknown",
    val packageName: String? = null,
    val domainOrHost: String? = null,
    val serviceTag: String = key.protocol.label,
    val alpn: String? = null,
    val httpSummary: String? = null,
    val dnsSummary: String? = null,
    val bytesSent: Long = 0L,
    val bytesReceived: Long = 0L,
    val packetCount: Int = 0,
    val startedAtMs: Long,
    val updatedAtMs: Long,
    val state: ConnectionState = ConnectionState.ACTIVE
)

data class CapturedPacket(
    val id: Long,
    val connectionId: String,
    val timestampMicros: Long,
    val direction: PacketDirection,
    val parsed: ParsedPacket,
    val protocolLabel: String,
    val summary: String,
    val domainOrHost: String? = null,
    val appName: String = "Unknown",
    val dnsInfo: DnsMessage? = null,
    val tlsInfo: TlsClientHelloInfo? = null,
    val httpInfo: HttpPreviewInfo? = null
)

data class CaptureStats(
    val isCapturing: Boolean = false,
    val totalPackets: Long = 0L,
    val totalBytesUp: Long = 0L,
    val totalBytesDown: Long = 0L,
    val activeConnections: Int = 0,
    val dnsQueriesCount: Long = 0L,
    val startedAtMs: Long? = null
)

data class CaptureSettings(
    val dnsServer: String = "8.8.8.8",
    val maxBufferedPackets: Int = 2000,
    val capturePayloads: Boolean = true,
    val blockQuicForTcpFallback: Boolean = false
)
