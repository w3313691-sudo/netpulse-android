package com.netpulse.debug.ui

import android.app.Application
import android.content.Intent
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.netpulse.debug.NetPulseApp
import com.netpulse.debug.data.CaptureSettings
import com.netpulse.debug.data.CaptureStats
import com.netpulse.debug.data.CapturedConnection
import com.netpulse.debug.data.CapturedPacket
import com.netpulse.debug.diagnostics.DnsLookupEngine
import com.netpulse.debug.diagnostics.DnsLookupResult
import com.netpulse.debug.diagnostics.PingEngine
import com.netpulse.debug.diagnostics.PingMode
import com.netpulse.debug.diagnostics.PingProbeResult
import com.netpulse.debug.diagnostics.TlsInspectionResult
import com.netpulse.debug.diagnostics.TlsInspector
import com.netpulse.debug.diagnostics.WebSocketLogEntry
import com.netpulse.debug.diagnostics.WebSocketStatus
import com.netpulse.debug.packet.DnsPacketParser
import com.netpulse.debug.packet.DnsRecordType
import com.netpulse.debug.packet.IpChecksum
import com.netpulse.debug.packet.IpPacketParser
import com.netpulse.debug.packet.PacketDirection
import com.netpulse.debug.packet.TcpFlags
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream

enum class CaptureViewMode(val label: String) {
    CONNECTIONS("Connections"),
    PACKETS("Packet Stream")
}

enum class ProtocolFilter(val label: String) {
    ALL("All"),
    TCP("TCP"),
    UDP("UDP"),
    DNS("DNS"),
    TLS("TLS"),
    HTTP("HTTP"),
    ICMP("ICMP")
}

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = NetPulseApp.repository
    private val wsManager = NetPulseApp.webSocketManager

    val stats: StateFlow<CaptureStats> = repository.stats
    val settings: StateFlow<CaptureSettings> = repository.settings
    val serviceError: StateFlow<String?> = repository.serviceError

    private val _searchQuery = MutableStateFlow("")
    val searchQuery: StateFlow<String> = _searchQuery.asStateFlow()

    private val _protocolFilter = MutableStateFlow(ProtocolFilter.ALL)
    val protocolFilter: StateFlow<ProtocolFilter> = _protocolFilter.asStateFlow()

    private val _captureViewMode = MutableStateFlow(CaptureViewMode.CONNECTIONS)
    val captureViewMode: StateFlow<CaptureViewMode> = _captureViewMode.asStateFlow()

    val filteredConnections: StateFlow<List<CapturedConnection>> = combine(
        repository.connections,
        _searchQuery,
        _protocolFilter
    ) { list, query, filter ->
        val q = query.trim().lowercase()
        list.filter { conn ->
            val matchesFilter = when (filter) {
                ProtocolFilter.ALL -> true
                ProtocolFilter.TCP -> conn.key.protocol.label == "TCP"
                ProtocolFilter.UDP -> conn.key.protocol.label == "UDP"
                ProtocolFilter.DNS -> conn.serviceTag == "DNS" || conn.key.remotePort == 53
                ProtocolFilter.TLS -> conn.serviceTag == "TLS" || conn.serviceTag == "HTTPS/TLS" || conn.key.remotePort == 443
                ProtocolFilter.HTTP -> conn.serviceTag == "HTTP" || conn.key.remotePort == 80
                ProtocolFilter.ICMP -> conn.key.protocol.label.startsWith("ICMP")
            }
            val matchesQuery = q.isEmpty() ||
                conn.appName.lowercase().contains(q) ||
                (conn.domainOrHost?.lowercase()?.contains(q) == true) ||
                conn.key.remoteIp.contains(q) ||
                conn.key.remotePort.toString().contains(q) ||
                (conn.httpSummary?.lowercase()?.contains(q) == true) ||
                (conn.dnsSummary?.lowercase()?.contains(q) == true)
            matchesFilter && matchesQuery
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val filteredPackets: StateFlow<List<CapturedPacket>> = combine(
        repository.packets,
        _searchQuery,
        _protocolFilter
    ) { list, query, filter ->
        val q = query.trim().lowercase()
        list.filter { pkt ->
            val matchesFilter = when (filter) {
                ProtocolFilter.ALL -> true
                ProtocolFilter.TCP -> pkt.parsed.protocol.label == "TCP"
                ProtocolFilter.UDP -> pkt.parsed.protocol.label == "UDP"
                ProtocolFilter.DNS -> pkt.protocolLabel == "DNS"
                ProtocolFilter.TLS -> pkt.protocolLabel.contains("TLS")
                ProtocolFilter.HTTP -> pkt.protocolLabel == "HTTP"
                ProtocolFilter.ICMP -> pkt.parsed.protocol.label.startsWith("ICMP")
            }
            val matchesQuery = q.isEmpty() ||
                pkt.appName.lowercase().contains(q) ||
                (pkt.domainOrHost?.lowercase()?.contains(q) == true) ||
                pkt.parsed.sourceIp.contains(q) ||
                pkt.parsed.destinationIp.contains(q) ||
                pkt.parsed.destinationPort.toString().contains(q) ||
                pkt.summary.lowercase().contains(q)
            matchesFilter && matchesQuery
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    fun allPacketsForConnection(connectionId: String): List<CapturedPacket> =
        repository.packets.value.filter { it.connectionId == connectionId }

    fun setSearchQuery(q: String) {
        _searchQuery.value = q
    }

    fun setProtocolFilter(filter: ProtocolFilter) {
        _protocolFilter.value = filter
    }

    fun setCaptureViewMode(mode: CaptureViewMode) {
        _captureViewMode.value = mode
    }

    fun clearCapture() {
        repository.clear()
    }

    fun clearServiceError() {
        repository.clearError()
    }

    fun updateDnsOverride(dns: String) {
        repository.updateSettings { it.copy(dnsServer = dns) }
    }

    fun updateCapturePayloads(enabled: Boolean) {
        repository.updateSettings { it.copy(capturePayloads = enabled) }
    }

    fun updateMaxBufferedPackets(limit: Int) {
        repository.updateSettings { it.copy(maxBufferedPackets = limit) }
    }

    fun exportPcapShareIntent(onReady: (Result<Pair<Intent, Int>>) -> Unit) {
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val exportDir = File(getApplication<Application>().cacheDir, "exports").apply {
                        mkdirs()
                    }
                    val file = File(exportDir, "netpulse_capture_${System.currentTimeMillis()}.pcap")
                    val count = FileOutputStream(file).use { out ->
                        repository.exportPcap(out)
                    }
                    val uri = FileProvider.getUriForFile(
                        getApplication(),
                        "${getApplication<Application>().packageName}.fileprovider",
                        file
                    )
                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                        type = "application/vnd.tcpdump.pcap"
                        putExtra(Intent.EXTRA_STREAM, uri)
                        putExtra(Intent.EXTRA_SUBJECT, "NetPulse Packet Capture ($count packets)")
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    shareIntent to count
                }
            }
            onReady(result)
        }
    }

    // --- DNS Diagnostics ---
    private val _dnsLoading = MutableStateFlow(false)
    val dnsLoading: StateFlow<Boolean> = _dnsLoading.asStateFlow()

    private val _dnsResult = MutableStateFlow<DnsLookupResult?>(null)
    val dnsResult: StateFlow<DnsLookupResult?> = _dnsResult.asStateFlow()

    fun runDnsLookup(domain: String, recordType: DnsRecordType, resolverIp: String) {
        viewModelScope.launch {
            _dnsLoading.value = true
            _dnsResult.value = DnsLookupEngine.lookup(domain, recordType, resolverIp)
            _dnsLoading.value = false
        }
    }

    // --- Ping Diagnostics ---
    private var pingJob: Job? = null
    private val _pingRunning = MutableStateFlow(false)
    val pingRunning: StateFlow<Boolean> = _pingRunning.asStateFlow()

    private val _pingResults = MutableStateFlow<List<PingProbeResult>>(emptyList())
    val pingResults: StateFlow<List<PingProbeResult>> = _pingResults.asStateFlow()

    fun startPing(host: String, mode: PingMode, port: Int, count: Int = 6) {
        pingJob?.cancel()
        _pingResults.value = emptyList()
        _pingRunning.value = true
        pingJob = viewModelScope.launch {
            try {
                PingEngine.runPing(host, mode, port, count).collect { probe ->
                    _pingResults.value = _pingResults.value + probe
                }
            } finally {
                _pingRunning.value = false
            }
        }
    }

    fun stopPing() {
        pingJob?.cancel()
        pingJob = null
        _pingRunning.value = false
    }

    // --- TLS Certificate Inspector ---
    private val _tlsLoading = MutableStateFlow(false)
    val tlsLoading: StateFlow<Boolean> = _tlsLoading.asStateFlow()

    private val _tlsResult = MutableStateFlow<TlsInspectionResult?>(null)
    val tlsResult: StateFlow<TlsInspectionResult?> = _tlsResult.asStateFlow()

    fun inspectTls(host: String, port: Int) {
        viewModelScope.launch {
            _tlsLoading.value = true
            _tlsResult.value = TlsInspector.inspect(host, port)
            _tlsLoading.value = false
        }
    }

    // --- WebSocket Diagnostics ---
    val wsStatus: StateFlow<WebSocketStatus> = wsManager.status
    val wsLogs: StateFlow<List<WebSocketLogEntry>> = wsManager.logs

    fun connectWebSocket(url: String, headersText: String) {
        val headers = headersText.lines()
            .mapNotNull { line ->
                val idx = line.indexOf(':')
                if (idx > 0) line.substring(0, idx).trim() to line.substring(idx + 1).trim() else null
            }
            .toMap()
        wsManager.connect(url, headers)
    }

    fun sendWebSocketMessage(text: String): Boolean = wsManager.sendMessage(text)

    fun disconnectWebSocket() = wsManager.disconnect()

    fun clearWebSocketLogs() = wsManager.clearLogs()

    // --- Sample traffic generator for offline / emulator testing ---
    fun injectSampleSession() {
        val baseUs = System.currentTimeMillis() * 1000L
        val dnsQuery = DnsPacketParser.buildQuery("api.github.com", DnsRecordType.A, transactionId = 0x4211)
        val rawDnsReq = IpChecksum.buildIpv4UdpPacket(
            sourceIp = "10.120.0.1",
            destinationIp = "8.8.8.8",
            sourcePort = 54321,
            destinationPort = 53,
            payload = dnsQuery
        )
        IpPacketParser.parse(rawDnsReq)?.let {
            repository.recordPacket(it, PacketDirection.OUTBOUND, 10142, "Demo Browser", "com.android.chrome", baseUs)
        }

        val httpReqPayload = "GET /users/octocat HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: NetPulse/1.0\r\nAccept: application/json\r\n\r\n".toByteArray()
        val rawTcpSyn = IpChecksum.buildIpv4TcpPacket(
            sourceIp = "10.120.0.1",
            destinationIp = "140.82.121.6",
            sourcePort = 49152,
            destinationPort = 80,
            sequenceNumber = 1000L,
            acknowledgmentNumber = 0L,
            flags = TcpFlags(syn = true)
        )
        IpPacketParser.parse(rawTcpSyn)?.let {
            repository.recordPacket(it, PacketDirection.OUTBOUND, 10142, "Demo App", "com.example.demo", baseUs + 1500)
        }

        val rawHttpReq = IpChecksum.buildIpv4TcpPacket(
            sourceIp = "10.120.0.1",
            destinationIp = "140.82.121.6",
            sourcePort = 49152,
            destinationPort = 80,
            sequenceNumber = 1001L,
            acknowledgmentNumber = 5001L,
            flags = TcpFlags(psh = true, ack = true),
            payload = httpReqPayload
        )
        IpPacketParser.parse(rawHttpReq)?.let {
            repository.recordPacket(it, PacketDirection.OUTBOUND, 10142, "Demo App", "com.example.demo", baseUs + 4200)
        }

        val httpRespPayload = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"login\":\"octocat\",\"id\":1}".toByteArray()
        val rawHttpResp = IpChecksum.buildIpv4TcpPacket(
            sourceIp = "140.82.121.6",
            destinationIp = "10.120.0.1",
            sourcePort = 80,
            destinationPort = 49152,
            sequenceNumber = 5001L,
            acknowledgmentNumber = 1001L + httpReqPayload.size,
            flags = TcpFlags(psh = true, ack = true),
            payload = httpRespPayload
        )
        IpPacketParser.parse(rawHttpResp)?.let {
            repository.recordPacket(it, PacketDirection.INBOUND, 10142, "Demo App", "com.example.demo", baseUs + 18500)
        }
    }

    override fun onCleared() {
        pingJob?.cancel()
        super.onCleared()
    }
}
