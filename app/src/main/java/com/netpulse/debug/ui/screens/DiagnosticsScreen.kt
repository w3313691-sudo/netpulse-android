package com.netpulse.debug.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netpulse.debug.diagnostics.PingMode
import com.netpulse.debug.packet.DnsRecordType
import com.netpulse.debug.ui.MainViewModel
import com.netpulse.debug.ui.components.KeyValueRow
import com.netpulse.debug.ui.components.SectionCard
import com.netpulse.debug.ui.components.StatusPill
import com.netpulse.debug.ui.theme.NetPulseColors

private enum class DiagTool(val label: String) {
    DNS("DNS Lookup"),
    PING("Ping"),
    TLS("TLS Certs")
}

@Composable
fun DiagnosticsScreen(viewModel: MainViewModel) {
    var selectedTool by rememberSaveable { mutableStateOf(DiagTool.DNS) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(NetPulseColors.Background)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
            DiagTool.entries.forEachIndexed { index, tool ->
                SegmentedButton(
                    selected = selectedTool == tool,
                    onClick = { selectedTool = tool },
                    shape = SegmentedButtonDefaults.itemShape(index, DiagTool.entries.size),
                    colors = SegmentedButtonDefaults.colors(
                        activeContainerColor = NetPulseColors.Cyan.copy(alpha = 0.18f),
                        activeContentColor = NetPulseColors.Cyan,
                        inactiveContainerColor = NetPulseColors.Surface,
                        inactiveContentColor = NetPulseColors.TextSecondary
                    )
                ) {
                    Text(tool.label, fontSize = 12.sp)
                }
            }
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            when (selectedTool) {
                DiagTool.DNS -> DnsLookupTool(viewModel)
                DiagTool.PING -> PingTool(viewModel)
                DiagTool.TLS -> TlsInspectorTool(viewModel)
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun DnsLookupTool(viewModel: MainViewModel) {
    var domain by rememberSaveable { mutableStateOf("api.github.com") }
    var resolver by rememberSaveable { mutableStateOf("8.8.8.8") }
    var recordType by rememberSaveable { mutableStateOf(DnsRecordType.A) }

    val loading by viewModel.dnsLoading.collectAsStateWithLifecycle()
    val result by viewModel.dnsResult.collectAsStateWithLifecycle()

    val recordChoices = listOf(
        DnsRecordType.A,
        DnsRecordType.AAAA,
        DnsRecordType.CNAME,
        DnsRecordType.MX,
        DnsRecordType.TXT,
        DnsRecordType.NS,
        DnsRecordType.PTR
    )
    val presetResolvers = listOf("8.8.8.8", "1.1.1.1", "9.9.9.9")

    SectionCard("DNS Wire Query") {
        OutlinedTextField(
            value = domain,
            onValueChange = { domain = it },
            label = { Text("Domain or PTR name") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = NetPulseColors.Cyan,
                unfocusedBorderColor = NetPulseColors.Border
            )
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            recordChoices.forEach { type ->
                val selected = recordType == type
                FilterChip(
                    selected = selected,
                    onClick = { recordType = type },
                    label = { Text(type.name, fontFamily = FontFamily.Monospace, fontSize = 12.sp) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = NetPulseColors.Indigo.copy(alpha = 0.2f),
                        selectedLabelColor = NetPulseColors.Indigo
                    )
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = resolver,
                onValueChange = { resolver = it },
                label = { Text("Resolver IP") },
                singleLine = true,
                modifier = Modifier.weight(1f),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = NetPulseColors.Cyan,
                    unfocusedBorderColor = NetPulseColors.Border
                )
            )
            presetResolvers.forEach { preset ->
                FilterChip(
                    selected = resolver == preset,
                    onClick = { resolver = preset },
                    label = { Text(preset, fontSize = 11.sp, fontFamily = FontFamily.Monospace) }
                )
            }
        }

        Button(
            onClick = { viewModel.runDnsLookup(domain, recordType, resolver) },
            enabled = !loading,
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(
                containerColor = NetPulseColors.Cyan,
                contentColor = Color(0xFF04131A)
            ),
            shape = RoundedCornerShape(8.dp)
        ) {
            if (loading) {
                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Color(0xFF04131A))
            } else {
                Text("Run DNS Lookup", fontWeight = FontWeight.Bold)
            }
        }
    }

    result?.let { res ->
        if (res.error != null) {
            SectionCard("Lookup Error") {
                Text(res.error, color = NetPulseColors.Rose, fontSize = 13.sp)
            }
        } else {
            val msg = res.message
            if (msg != null) {
                SectionCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Response (${res.latencyMs} ms)", color = NetPulseColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (res.usedTcpFallback) StatusPill("TCP", NetPulseColors.Amber)
                            StatusPill(
                                msg.rcodeLabel,
                                if (msg.rcode == 0) NetPulseColors.Emerald else NetPulseColors.Rose
                            )
                        }
                    }
                    KeyValueRow("Resolver", res.resolver)
                    KeyValueRow("Flags", "AA=${msg.isAuthoritative} RD=${msg.recursionDesired} RA=${msg.recursionAvailable}")

                    if (msg.answers.isEmpty()) {
                        Text("No answer records returned.", color = NetPulseColors.TextSecondary, fontSize = 12.sp)
                    } else {
                        Text("Answers (${msg.answers.size})", color = NetPulseColors.Cyan, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        msg.answers.forEach { rec ->
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(NetPulseColors.SurfaceVariant)
                                    .padding(8.dp)
                            ) {
                                Column {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        StatusPill(rec.type.name, NetPulseColors.Indigo)
                                        Text("TTL ${rec.ttlSeconds}s", color = NetPulseColors.TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                    }
                                    Spacer(Modifier.height(4.dp))
                                    Text(rec.value, color = NetPulseColors.TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
                                    Text(rec.name, color = NetPulseColors.TextMuted, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PingTool(viewModel: MainViewModel) {
    var host by rememberSaveable { mutableStateOf("1.1.1.1") }
    var portText by rememberSaveable { mutableStateOf("443") }
    var mode by rememberSaveable { mutableStateOf(PingMode.TCP_CONNECT) }

    val isRunning by viewModel.pingRunning.collectAsStateWithLifecycle()
    val results by viewModel.pingResults.collectAsStateWithLifecycle()

    SectionCard("Reachability & Latency Probe") {
        OutlinedTextField(
            value = host,
            onValueChange = { host = it },
            label = { Text("Host or IP") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = NetPulseColors.Cyan,
                unfocusedBorderColor = NetPulseColors.Border
            )
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            PingMode.entries.forEach { m ->
                FilterChip(
                    selected = mode == m,
                    onClick = { mode = m },
                    label = { Text(m.label, fontSize = 12.sp) }
                )
            }
            if (mode == PingMode.TCP_CONNECT) {
                OutlinedTextField(
                    value = portText,
                    onValueChange = { portText = it.filter(Char::isDigit).take(5) },
                    label = { Text("Port") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f)
                )
            }
        }

        Button(
            onClick = {
                if (isRunning) {
                    viewModel.stopPing()
                } else {
                    val port = portText.toIntOrNull()?.coerceIn(1, 65535) ?: 443
                    viewModel.startPing(host, mode, port, count = 6)
                }
            },
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(
                containerColor = if (isRunning) NetPulseColors.Rose else NetPulseColors.Cyan,
                contentColor = if (isRunning) Color.White else Color(0xFF04131A)
            ),
            shape = RoundedCornerShape(8.dp)
        ) {
            Text(if (isRunning) "Stop Ping" else "Start Ping (6 probes)", fontWeight = FontWeight.Bold)
        }
    }

    if (results.isNotEmpty()) {
        val okRtts = results.mapNotNull { if (it.success) it.rttMs else null }
        val lossPct = ((results.size - okRtts.size) * 100.0 / results.size)
        SectionCard("Summary (${results.size} probes)") {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Min: ${okRtts.minOrNull()?.let { "%.1f ms".format(it) } ?: "-"}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = NetPulseColors.Emerald)
                Text("Avg: ${if (okRtts.isNotEmpty()) "%.1f ms".format(okRtts.average()) else "-"}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = NetPulseColors.Cyan)
                Text("Max: ${okRtts.maxOrNull()?.let { "%.1f ms".format(it) } ?: "-"}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = NetPulseColors.Amber)
                Text("Loss: ${"%.0f%%".format(lossPct)}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = if (lossPct > 0) NetPulseColors.Rose else NetPulseColors.Emerald)
            }

            results.forEach { probe ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(6.dp))
                        .background(NetPulseColors.SurfaceVariant)
                        .padding(horizontal = 10.dp, vertical = 7.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "#${probe.sequence}  ${probe.detail}",
                        color = if (probe.success) NetPulseColors.TextPrimary else NetPulseColors.Rose,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        modifier = Modifier.weight(1f)
                    )
                    probe.rttMs?.let { rtt ->
                        StatusPill("${"%.1f".format(rtt)}ms", NetPulseColors.Emerald)
                    }
                }
            }
        }
    }
}

@Composable
private fun TlsInspectorTool(viewModel: MainViewModel) {
    var host by rememberSaveable { mutableStateOf("github.com") }
    var portText by rememberSaveable { mutableStateOf("443") }

    val loading by viewModel.tlsLoading.collectAsStateWithLifecycle()
    val result by viewModel.tlsResult.collectAsStateWithLifecycle()

    SectionCard("TLS Handshake & X.509 Chain Inspector") {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = host,
                onValueChange = { host = it },
                label = { Text("Hostname") },
                singleLine = true,
                modifier = Modifier.weight(0.72f)
            )
            OutlinedTextField(
                value = portText,
                onValueChange = { portText = it.filter(Char::isDigit).take(5) },
                label = { Text("Port") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.weight(0.28f)
            )
        }

        Button(
            onClick = {
                val port = portText.toIntOrNull()?.coerceIn(1, 65535) ?: 443
                viewModel.inspectTls(host, port)
            },
            enabled = !loading,
            modifier = Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(
                containerColor = NetPulseColors.Cyan,
                contentColor = Color(0xFF04131A)
            ),
            shape = RoundedCornerShape(8.dp)
        ) {
            if (loading) {
                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = Color(0xFF04131A))
            } else {
                Text("Inspect TLS Certificate", fontWeight = FontWeight.Bold)
            }
        }
    }

    result?.let { res ->
        if (res.error != null) {
            SectionCard("TLS Inspection Failed") {
                Text(res.error, color = NetPulseColors.Rose, fontSize = 13.sp)
            }
        } else {
            SectionCard("Handshake Summary") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("${res.host}:${res.port}", color = NetPulseColors.TextPrimary, fontWeight = FontWeight.Bold)
                    StatusPill(
                        if (res.isTrustedBySystem) "TRUSTED" else "UNTRUSTED",
                        if (res.isTrustedBySystem) NetPulseColors.Emerald else NetPulseColors.Rose
                    )
                }
                KeyValueRow("Resolved IP", res.resolvedIp ?: "-")
                KeyValueRow("Protocol", res.protocol ?: "-", NetPulseColors.Emerald)
                KeyValueRow("Cipher Suite", res.cipherSuite ?: "-")
                res.negotiatedAlpn?.let { KeyValueRow("ALPN", it, NetPulseColors.Cyan) }
                KeyValueRow("Handshake RTT", "${res.handshakeLatencyMs} ms")
                KeyValueRow("Trust Check", res.trustStatusMessage, if (res.isTrustedBySystem) NetPulseColors.Emerald else NetPulseColors.Rose)
            }

            res.certificates.forEach { cert ->
                SectionCard("Certificate #${cert.index + 1}") {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(cert.publicKeyInfo, color = NetPulseColors.Cyan, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        StatusPill(
                            if (cert.isExpired) "EXPIRED" else "${cert.daysRemaining}d left",
                            if (cert.isExpired) NetPulseColors.Rose else if (cert.daysRemaining < 14) NetPulseColors.Amber else NetPulseColors.Emerald
                        )
                    }
                    KeyValueRow("Subject", cert.subject)
                    KeyValueRow("Issuer", cert.issuer)
                    KeyValueRow("Validity", "${cert.validFrom} -> ${cert.validUntil}")
                    KeyValueRow("Sig Alg", cert.signatureAlgorithm)
                    if (cert.subjectAlternativeNames.isNotEmpty()) {
                        KeyValueRow("SANs", cert.subjectAlternativeNames.joinToString(", "))
                    }
                    KeyValueRow("SHA-256", cert.sha256Fingerprint)
                }
            }
        }
    }
}
