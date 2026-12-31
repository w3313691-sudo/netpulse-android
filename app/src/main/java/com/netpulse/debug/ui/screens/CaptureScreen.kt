package com.netpulse.debug.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netpulse.debug.data.CaptureStats
import com.netpulse.debug.data.CapturedConnection
import com.netpulse.debug.data.CapturedPacket
import com.netpulse.debug.data.ConnectionState
import com.netpulse.debug.packet.PacketDirection
import com.netpulse.debug.pcap.HexDumpFormatter
import com.netpulse.debug.ui.CaptureViewMode
import com.netpulse.debug.ui.MainViewModel
import com.netpulse.debug.ui.ProtocolFilter
import com.netpulse.debug.ui.components.KeyValueRow
import com.netpulse.debug.ui.components.SectionCard
import com.netpulse.debug.ui.components.StatusPill
import com.netpulse.debug.ui.components.formatBytes
import com.netpulse.debug.ui.components.formatTimeMs
import com.netpulse.debug.ui.components.protocolColor
import com.netpulse.debug.ui.theme.NetPulseColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CaptureScreen(
    viewModel: MainViewModel,
    onToggleVpn: (Boolean) -> Unit,
    onExportPcap: () -> Unit
) {
    val stats by viewModel.stats.collectAsStateWithLifecycle()
    val connections by viewModel.filteredConnections.collectAsStateWithLifecycle()
    val packets by viewModel.filteredPackets.collectAsStateWithLifecycle()
    val searchQuery by viewModel.searchQuery.collectAsStateWithLifecycle()
    val protocolFilter by viewModel.protocolFilter.collectAsStateWithLifecycle()
    val viewMode by viewModel.captureViewMode.collectAsStateWithLifecycle()
    val serviceError by viewModel.serviceError.collectAsStateWithLifecycle()

    var selectedPacket by remember { mutableStateOf<CapturedPacket?>(null) }
    var selectedConnection by remember { mutableStateOf<CapturedConnection?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(NetPulseColors.Background)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        CaptureControlBanner(
            stats = stats,
            onToggleVpn = onToggleVpn,
            onExportPcap = onExportPcap,
            onClear = { viewModel.clearCapture() }
        )

        if (serviceError != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(NetPulseColors.Rose.copy(alpha = 0.14f))
                    .border(1.dp, NetPulseColors.Rose.copy(alpha = 0.4f), RoundedCornerShape(10.dp))
                    .clickable { viewModel.clearServiceError() }
                    .padding(10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = serviceError ?: "",
                    color = NetPulseColors.Rose,
                    fontSize = 12.sp,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = "Dismiss",
                    color = NetPulseColors.TextSecondary,
                    fontSize = 11.sp
                )
            }
        }

        // Search & filters
        OutlinedTextField(
            value = searchQuery,
            onValueChange = viewModel::setSearchQuery,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            placeholder = {
                Text(
                    "Filter by domain, IP, port, app, or summary...",
                    fontSize = 13.sp,
                    color = NetPulseColors.TextMuted
                )
            },
            leadingIcon = {
                Icon(Icons.Default.Search, contentDescription = null, tint = NetPulseColors.TextSecondary)
            },
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = NetPulseColors.Cyan,
                unfocusedBorderColor = NetPulseColors.Border,
                focusedContainerColor = NetPulseColors.Surface,
                unfocusedContainerColor = NetPulseColors.Surface
            ),
            shape = RoundedCornerShape(10.dp)
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            ProtocolFilter.entries.forEach { filter ->
                val selected = protocolFilter == filter
                FilterChip(
                    selected = selected,
                    onClick = { viewModel.setProtocolFilter(filter) },
                    label = { Text(filter.label, fontSize = 12.sp) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = NetPulseColors.Cyan.copy(alpha = 0.18f),
                        selectedLabelColor = NetPulseColors.Cyan,
                        containerColor = NetPulseColors.Surface,
                        labelColor = NetPulseColors.TextSecondary
                    ),
                    border = FilterChipDefaults.filterChipBorder(
                        enabled = true,
                        selected = selected,
                        borderColor = NetPulseColors.Border,
                        selectedBorderColor = NetPulseColors.Cyan.copy(alpha = 0.5f)
                    )
                )
            }
        }

        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            CaptureViewMode.entries.forEachIndexed { index, mode ->
                SegmentedButton(
                    selected = viewMode == mode,
                    onClick = { viewModel.setCaptureViewMode(mode) },
                    shape = SegmentedButtonDefaults.itemShape(index, CaptureViewMode.entries.size),
                    colors = SegmentedButtonDefaults.colors(
                        activeContainerColor = NetPulseColors.Cyan.copy(alpha = 0.18f),
                        activeContentColor = NetPulseColors.Cyan,
                        inactiveContainerColor = NetPulseColors.Surface,
                        inactiveContentColor = NetPulseColors.TextSecondary
                    )
                ) {
                    val count = if (mode == CaptureViewMode.CONNECTIONS) connections.size else packets.size
                    Text("${mode.label} ($count)", fontSize = 12.sp)
                }
            }
        }

        // Main traffic list
        when (viewMode) {
            CaptureViewMode.CONNECTIONS -> {
                if (connections.isEmpty()) {
                    EmptyCaptureCard(
                        isCapturing = stats.isCapturing,
                        onLoadSample = { viewModel.injectSampleSession() }
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        contentPadding = PaddingValues(bottom = 12.dp)
                    ) {
                        items(connections, key = { it.id }) { conn ->
                            ConnectionRowCard(
                                connection = conn,
                                onClick = { selectedConnection = conn }
                            )
                        }
                    }
                }
            }

            CaptureViewMode.PACKETS -> {
                if (packets.isEmpty()) {
                    EmptyCaptureCard(
                        isCapturing = stats.isCapturing,
                        onLoadSample = { viewModel.injectSampleSession() }
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        contentPadding = PaddingValues(bottom = 12.dp)
                    ) {
                        items(packets, key = { it.id }) { pkt ->
                            PacketRowCard(
                                packet = pkt,
                                onClick = { selectedPacket = pkt }
                            )
                        }
                    }
                }
            }
        }
    }

    selectedConnection?.let { conn ->
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val flowPackets = remember(conn.id, packets.size) {
            viewModel.allPacketsForConnection(conn.id)
        }
        ModalBottomSheet(
            onDismissRequest = { selectedConnection = null },
            sheetState = sheetState,
            containerColor = NetPulseColors.Surface
        ) {
            ConnectionDetailSheet(
                connection = conn,
                packets = flowPackets,
                onSelectPacket = { pkt ->
                    selectedConnection = null
                    selectedPacket = pkt
                }
            )
        }
    }

    selectedPacket?.let { pkt ->
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { selectedPacket = null },
            sheetState = sheetState,
            containerColor = NetPulseColors.Surface
        ) {
            PacketDetailSheet(packet = pkt)
        }
    }
}

@Composable
private fun CaptureControlBanner(
    stats: CaptureStats,
    onToggleVpn: (Boolean) -> Unit,
    onExportPcap: () -> Unit,
    onClear: () -> Unit
) {
    SectionCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(if (stats.isCapturing) NetPulseColors.Emerald else NetPulseColors.TextMuted)
                )
                Column {
                    Text(
                        text = if (stats.isCapturing) "Local VPN Capture Active" else "VPN Capture Idle",
                        color = NetPulseColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 15.sp
                    )
                    Text(
                        text = if (stats.isCapturing) {
                            "${stats.activeConnections} active flows • ${stats.dnsQueriesCount} DNS"
                        } else {
                            "Captures TCP, UDP, DNS without root"
                        },
                        color = NetPulseColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onExportPcap, enabled = stats.totalPackets > 0) {
                    Icon(
                        Icons.Default.FileDownload,
                        contentDescription = "Export PCAP",
                        tint = if (stats.totalPackets > 0) NetPulseColors.Cyan else NetPulseColors.TextMuted
                    )
                }
                IconButton(onClick = onClear, enabled = stats.totalPackets > 0) {
                    Icon(
                        Icons.Default.DeleteSweep,
                        contentDescription = "Clear Capture",
                        tint = if (stats.totalPackets > 0) NetPulseColors.TextSecondary else NetPulseColors.TextMuted
                    )
                }
                Button(
                    onClick = { onToggleVpn(!stats.isCapturing) },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (stats.isCapturing) NetPulseColors.Rose else NetPulseColors.Cyan,
                        contentColor = if (stats.isCapturing) Color.White else Color(0xFF04131A)
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Icon(
                        imageVector = if (stats.isCapturing) Icons.Default.Stop else Icons.Default.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(
                        text = if (stats.isCapturing) "Stop" else "Start",
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp
                    )
                }
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .background(NetPulseColors.SurfaceVariant)
                .padding(horizontal = 10.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            MetricItem("Packets", stats.totalPackets.toString(), NetPulseColors.Cyan)
            MetricItem("TX Up", formatBytes(stats.totalBytesUp), NetPulseColors.Amber)
            MetricItem("RX Down", formatBytes(stats.totalBytesDown), NetPulseColors.Emerald)
            MetricItem("Flows", stats.activeConnections.toString(), NetPulseColors.Indigo)
        }
    }
}

@Composable
private fun MetricItem(label: String, value: String, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, color = color, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
        Text(label, color = NetPulseColors.TextMuted, fontSize = 11.sp)
    }
}

@Composable
private fun ConnectionRowCard(
    connection: CapturedConnection,
    onClick: () -> Unit
) {
    val protoColor = protocolColor(connection.serviceTag)
    val stateColor = when (connection.state) {
        ConnectionState.ESTABLISHED, ConnectionState.ACTIVE -> NetPulseColors.Emerald
        ConnectionState.SYN_SENT -> NetPulseColors.Amber
        ConnectionState.RESET -> NetPulseColors.Rose
        ConnectionState.FIN_WAIT, ConnectionState.CLOSED -> NetPulseColors.TextMuted
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(NetPulseColors.Surface)
            .border(1.dp, NetPulseColors.Border, RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                StatusPill(connection.serviceTag, protoColor)
                Text(
                    text = connection.domainOrHost ?: "${connection.key.remoteIp}:${connection.key.remotePort}",
                    color = NetPulseColors.TextPrimary,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 13.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            StatusPill(connection.state.label, stateColor)
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "${connection.appName} • ${connection.key.remoteIp}:${connection.key.remotePort}",
                color = NetPulseColors.TextSecondary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = "↑${formatBytes(connection.bytesSent)} ↓${formatBytes(connection.bytesReceived)} (${connection.packetCount})",
                color = NetPulseColors.TextMuted,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace
            )
        }

        val detailLine = connection.httpSummary ?: connection.dnsSummary
        if (detailLine != null) {
            Text(
                text = detailLine,
                color = NetPulseColors.Cyan,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun PacketRowCard(
    packet: CapturedPacket,
    onClick: () -> Unit
) {
    val protoColor = protocolColor(packet.protocolLabel)
    val isOut = packet.direction == PacketDirection.OUTBOUND
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(NetPulseColors.Surface)
            .border(1.dp, NetPulseColors.Border, RoundedCornerShape(8.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                Icon(
                    imageVector = if (isOut) Icons.Default.ArrowUpward else Icons.Default.ArrowDownward,
                    contentDescription = null,
                    tint = if (isOut) NetPulseColors.Amber else NetPulseColors.Emerald,
                    modifier = Modifier.size(14.dp)
                )
                StatusPill(packet.protocolLabel, protoColor)
                Text(
                    text = "${packet.parsed.sourceIp}:${packet.parsed.sourcePort} -> ${packet.parsed.destinationIp}:${packet.parsed.destinationPort}",
                    color = NetPulseColors.TextPrimary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = "${packet.parsed.totalLength}B",
                color = NetPulseColors.TextSecondary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = packet.summary,
                color = NetPulseColors.TextSecondary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = formatTimeMs(packet.timestampMicros / 1000L),
                color = NetPulseColors.TextMuted,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace
            )
        }
    }
}

@Composable
private fun EmptyCaptureCard(
    isCapturing: Boolean,
    onLoadSample: () -> Unit
) {
    SectionCard(modifier = Modifier.padding(top = 12.dp)) {
        Text(
            text = if (isCapturing) "Waiting for network traffic..." else "No packets captured yet",
            color = NetPulseColors.TextPrimary,
            fontWeight = FontWeight.SemiBold,
            fontSize = 15.sp
        )
        Text(
            text = if (isCapturing) {
                "Open any app or run a DNS/TLS probe in the Diagnostics tab to observe packets live."
            } else {
                "Tap Start above to activate the local Android VpnService tunnel, or load a sample capture to inspect PCAP & payload tools immediately."
            },
            color = NetPulseColors.TextSecondary,
            fontSize = 13.sp
        )
        if (!isCapturing) {
            OutlinedButton(
                onClick = onLoadSample,
                shape = RoundedCornerShape(8.dp)
            ) {
                Text("Load Sample Capture", color = NetPulseColors.Cyan, fontSize = 13.sp)
            }
        }
    }
}

@Composable
private fun ConnectionDetailSheet(
    connection: CapturedConnection,
    packets: List<CapturedPacket>,
    onSelectPacket: (CapturedPacket) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = connection.domainOrHost ?: "${connection.key.remoteIp}:${connection.key.remotePort}",
                color = NetPulseColors.TextPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 17.sp,
                modifier = Modifier.weight(1f)
            )
            StatusPill(connection.serviceTag, protocolColor(connection.serviceTag))
        }

        SectionCard("Flow Metadata") {
            KeyValueRow("Application", "${connection.appName} (UID ${connection.uid})")
            connection.packageName?.let { KeyValueRow("Package", it) }
            KeyValueRow("Local Endpoint", "${connection.key.localIp}:${connection.key.localPort}")
            KeyValueRow("Remote Endpoint", "${connection.key.remoteIp}:${connection.key.remotePort}")
            connection.alpn?.let { KeyValueRow("ALPN", it) }
            connection.httpSummary?.let { KeyValueRow("HTTP", it, NetPulseColors.Amber) }
            connection.dnsSummary?.let { KeyValueRow("DNS", it, NetPulseColors.Indigo) }
            KeyValueRow("Traffic", "Up ${formatBytes(connection.bytesSent)} / Down ${formatBytes(connection.bytesReceived)}")
            KeyValueRow("Packets", "${packets.size} buffered")
        }

        Text(
            text = "Packets in Flow (${packets.size})",
            color = NetPulseColors.TextPrimary,
            fontWeight = FontWeight.SemiBold,
            fontSize = 14.sp
        )
        packets.take(30).forEach { pkt ->
            PacketRowCard(packet = pkt, onClick = { onSelectPacket(pkt) })
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun PacketDetailSheet(packet: CapturedPacket) {
    val parsed = packet.parsed
    val hexDump = remember(packet.id) { HexDumpFormatter.format(parsed.payload) }
    val rawIpHex = remember(packet.id) { HexDumpFormatter.format(parsed.rawBytes, maxBytes = 512) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Packet #${packet.id}",
                color = NetPulseColors.TextPrimary,
                fontWeight = FontWeight.Bold,
                fontSize = 17.sp
            )
            StatusPill(packet.protocolLabel, protocolColor(packet.protocolLabel))
        }

        SectionCard("IP & Transport Layer") {
            KeyValueRow("Timestamp", formatTimeMs(packet.timestampMicros / 1000L))
            KeyValueRow("Direction", packet.direction.name)
            KeyValueRow("App", packet.appName)
            KeyValueRow("Source", "${parsed.sourceIp}:${parsed.sourcePort}")
            KeyValueRow("Destination", "${parsed.destinationIp}:${parsed.destinationPort}")
            KeyValueRow("IP Version", "${parsed.ipVersion.name} (TTL ${parsed.ttlOrHopLimit})")
            KeyValueRow("Sizes", "Total ${parsed.totalLength}B | IP ${parsed.ipHeaderLength}B | Transport ${parsed.transportHeaderLength}B | Payload ${parsed.payloadLength}B")
            parsed.tcpFlags?.let { flags ->
                KeyValueRow("TCP Flags", flags.formatShort(), NetPulseColors.Cyan)
                KeyValueRow("Seq / Ack", "Seq=${parsed.sequenceNumber}  Ack=${parsed.acknowledgmentNumber}  Win=${parsed.windowSize}")
            }
            parsed.icmpType?.let {
                KeyValueRow("ICMP", "Type=$it  Code=${parsed.icmpCode}")
            }
        }

        packet.dnsInfo?.let { dns ->
            SectionCard("DNS Wire Decode (${dns.rcodeLabel})") {
                KeyValueRow("Transaction ID", "0x%04X".format(dns.transactionId))
                KeyValueRow("Flags", if (dns.isResponse) "Response (RA=${dns.recursionAvailable})" else "Query (RD=${dns.recursionDesired})")
                dns.questions.forEach { q ->
                    KeyValueRow("Question", "${q.type.name} ${q.name}")
                }
                dns.answers.forEach { ans ->
                    KeyValueRow("Answer (${ans.type.name})", "${ans.value} (TTL ${ans.ttlSeconds}s)", NetPulseColors.Emerald)
                }
            }
        }

        packet.tlsInfo?.let { tls ->
            SectionCard("TLS ClientHello") {
                KeyValueRow("Version Hint", tls.tlsVersionHint, NetPulseColors.Emerald)
                KeyValueRow("SNI Host", tls.sniHost ?: "(none)")
                if (tls.alpnProtocols.isNotEmpty()) {
                    KeyValueRow("ALPN", tls.alpnProtocols.joinToString(", "))
                }
            }
        }

        SectionCard("Payload Hex + ASCII (${parsed.payloadLength} bytes)") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(NetPulseColors.Background)
                    .horizontalScroll(rememberScrollState())
                    .padding(10.dp)
            ) {
                Text(
                    text = hexDump,
                    color = NetPulseColors.TextPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    lineHeight = 16.sp
                )
            }
        }

        SectionCard("Raw IP Frame Preview") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(NetPulseColors.Background)
                    .horizontalScroll(rememberScrollState())
                    .padding(10.dp)
            ) {
                Text(
                    text = rawIpHex,
                    color = NetPulseColors.TextSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    lineHeight = 15.sp
                )
            }
        }

        Spacer(Modifier.height(24.dp))
    }
}
