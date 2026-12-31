package com.netpulse.debug.packet

enum class IpVersion(val code: Int) {
    IPV4(4),
    IPV6(6)
}

enum class TransportProtocol(val ipNumber: Int, val label: String) {
    ICMP(1, "ICMP"),
    TCP(6, "TCP"),
    UDP(17, "UDP"),
    ICMPV6(58, "ICMPv6"),
    OTHER(-1, "OTHER");

    companion object {
        fun fromIpNumber(num: Int): TransportProtocol = when (num) {
            1 -> ICMP
            6 -> TCP
            17 -> UDP
            58 -> ICMPV6
            else -> OTHER
        }
    }
}

enum class PacketDirection {
    OUTBOUND,
    INBOUND
}

data class TcpFlags(
    val fin: Boolean = false,
    val syn: Boolean = false,
    val rst: Boolean = false,
    val psh: Boolean = false,
    val ack: Boolean = false,
    val urg: Boolean = false
) {
    fun toBitmask(): Int {
        var mask = 0
        if (fin) mask = mask or 0x01
        if (syn) mask = mask or 0x02
        if (rst) mask = mask or 0x04
        if (psh) mask = mask or 0x08
        if (ack) mask = mask or 0x10
        if (urg) mask = mask or 0x20
        return mask
    }

    fun formatShort(): String = buildString {
        if (syn) append("SYN ")
        if (ack) append("ACK ")
        if (fin) append("FIN ")
        if (rst) append("RST ")
        if (psh) append("PSH ")
        if (urg) append("URG ")
    }.trim().ifEmpty { "NONE" }

    companion object {
        fun fromBitmask(mask: Int): TcpFlags = TcpFlags(
            fin = (mask and 0x01) != 0,
            syn = (mask and 0x02) != 0,
            rst = (mask and 0x04) != 0,
            psh = (mask and 0x08) != 0,
            ack = (mask and 0x10) != 0,
            urg = (mask and 0x20) != 0
        )
    }
}

data class ParsedPacket(
    val ipVersion: IpVersion,
    val protocol: TransportProtocol,
    val sourceIp: String,
    val destinationIp: String,
    val sourcePort: Int,
    val destinationPort: Int,
    val totalLength: Int,
    val ipHeaderLength: Int,
    val transportHeaderLength: Int,
    val ttlOrHopLimit: Int,
    val tcpFlags: TcpFlags? = null,
    val sequenceNumber: Long = 0L,
    val acknowledgmentNumber: Long = 0L,
    val windowSize: Int = 0,
    val icmpType: Int? = null,
    val icmpCode: Int? = null,
    val payloadOffset: Int,
    val payloadLength: Int,
    val rawBytes: ByteArray
) {
    val payload: ByteArray
        get() = if (payloadLength <= 0 || payloadOffset >= rawBytes.size) {
            ByteArray(0)
        } else {
            rawBytes.copyOfRange(payloadOffset, minOf(rawBytes.size, payloadOffset + payloadLength))
        }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParsedPacket) return false
        return ipVersion == other.ipVersion &&
            protocol == other.protocol &&
            sourceIp == other.sourceIp &&
            destinationIp == other.destinationIp &&
            sourcePort == other.sourcePort &&
            destinationPort == other.destinationPort &&
            totalLength == other.totalLength &&
            rawBytes.contentEquals(other.rawBytes)
    }

    override fun hashCode(): Int {
        var result = ipVersion.hashCode()
        result = 31 * result + protocol.hashCode()
        result = 31 * result + sourceIp.hashCode()
        result = 31 * result + destinationIp.hashCode()
        result = 31 * result + sourcePort
        result = 31 * result + destinationPort
        result = 31 * result + rawBytes.contentHashCode()
        return result
    }
}

data class DnsQuestion(
    val name: String,
    val type: DnsRecordType,
    val qClass: Int = 1
)

data class DnsRecord(
    val name: String,
    val type: DnsRecordType,
    val ttlSeconds: Long,
    val value: String
)

enum class DnsRecordType(val code: Int) {
    A(1),
    NS(2),
    CNAME(5),
    SOA(6),
    PTR(12),
    MX(15),
    TXT(16),
    AAAA(28),
    SRV(33),
    HTTPS(65),
    ANY(255),
    UNKNOWN(-1);

    companion object {
        fun fromCode(code: Int): DnsRecordType = entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

data class DnsMessage(
    val transactionId: Int,
    val isResponse: Boolean,
    val opcode: Int,
    val rcode: Int,
    val isAuthoritative: Boolean,
    val isTruncated: Boolean,
    val recursionDesired: Boolean,
    val recursionAvailable: Boolean,
    val questions: List<DnsQuestion>,
    val answers: List<DnsRecord>,
    val authorities: List<DnsRecord> = emptyList(),
    val additionals: List<DnsRecord> = emptyList()
) {
    val rcodeLabel: String
        get() = when (rcode) {
            0 -> "NOERROR"
            1 -> "FORMERR"
            2 -> "SERVFAIL"
            3 -> "NXDOMAIN"
            4 -> "NOTIMP"
            5 -> "REFUSED"
            else -> "RCODE_$rcode"
        }
}

data class TlsClientHelloInfo(
    val sniHost: String?,
    val alpnProtocols: List<String>,
    val tlsVersionHint: String
)

data class HttpPreviewInfo(
    val isRequest: Boolean,
    val summaryLine: String,
    val host: String?
)
