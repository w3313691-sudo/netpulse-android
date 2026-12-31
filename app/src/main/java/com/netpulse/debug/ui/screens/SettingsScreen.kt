package com.netpulse.debug.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netpulse.debug.ui.MainViewModel
import com.netpulse.debug.ui.components.SectionCard
import com.netpulse.debug.ui.theme.NetPulseColors

@Composable
fun SettingsScreen(
    viewModel: MainViewModel,
    onExportPcap: () -> Unit
) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val stats by viewModel.stats.collectAsStateWithLifecycle()
    var dnsInput by remember(settings.dnsServer) { mutableStateOf(settings.dnsServer) }

    val bufferChoices = listOf(500, 2000, 5000)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(NetPulseColors.Background)
            .padding(horizontal = 14.dp, vertical = 10.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard("VPN Tunnel DNS") {
            Text(
                text = "Upstream DNS server assigned to the local VPN TUN interface. Changes apply on next VPN start.",
                color = NetPulseColors.TextSecondary,
                fontSize = 12.sp
            )
            OutlinedTextField(
                value = dnsInput,
                onValueChange = {
                    dnsInput = it
                    viewModel.updateDnsOverride(it.trim())
                },
                label = { Text("DNS Server IP") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("8.8.8.8", "1.1.1.1", "9.9.9.9").forEach { preset ->
                    FilterChip(
                        selected = settings.dnsServer == preset,
                        onClick = {
                            dnsInput = preset
                            viewModel.updateDnsOverride(preset)
                        },
                        label = { Text(preset, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
                    )
                }
            }
        }

        SectionCard("Capture Engine") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Inspect Packet Payloads", color = NetPulseColors.TextPrimary, fontWeight = FontWeight.Medium)
                    Text(
                        "Parse DNS wire answers, TLS SNI/ALPN, HTTP summaries, and hex dumps.",
                        color = NetPulseColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
                Switch(
                    checked = settings.capturePayloads,
                    onCheckedChange = viewModel::updateCapturePayloads
                )
            }

            Text("Ring Buffer Capacity (Packets)", color = NetPulseColors.TextPrimary, fontWeight = FontWeight.Medium, fontSize = 13.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                bufferChoices.forEach { limit ->
                    FilterChip(
                        selected = settings.maxBufferedPackets == limit,
                        onClick = { viewModel.updateMaxBufferedPackets(limit) },
                        label = { Text("$limit", fontFamily = FontFamily.Monospace) }
                    )
                }
            }
        }

        SectionCard("PCAP & Testing Utilities") {
            Button(
                onClick = onExportPcap,
                enabled = stats.totalPackets > 0,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = NetPulseColors.Cyan,
                    contentColor = Color(0xFF04131A)
                ),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text("Export Buffered Capture as .pcap (${stats.totalPackets} pkts)", fontWeight = FontWeight.Bold)
            }

            OutlinedButton(
                onClick = { viewModel.injectSampleSession() },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text("Inject Sample DNS + HTTP Packets", color = NetPulseColors.Emerald)
            }

            OutlinedButton(
                onClick = { viewModel.clearCapture() },
                enabled = stats.totalPackets > 0,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text("Clear Captured Session", color = NetPulseColors.Rose)
            }
        }

        SectionCard("About NetPulse") {
            Text(
                text = "NetPulse uses Android VpnService to capture local IPv4 TCP/UDP/DNS traffic without root, exports standard libpcap (LINKTYPE_RAW=101) files compatible with Wireshark, and includes on-device DNS, Ping, TLS X.509, and WebSocket diagnostics.",
                color = NetPulseColors.TextSecondary,
                fontSize = 12.sp
            )
        }

        Spacer(Modifier.height(16.dp))
    }
}
