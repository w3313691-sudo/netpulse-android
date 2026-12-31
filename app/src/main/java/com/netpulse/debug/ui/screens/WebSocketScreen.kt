package com.netpulse.debug.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netpulse.debug.diagnostics.WebSocketStatus
import com.netpulse.debug.diagnostics.WsLogKind
import com.netpulse.debug.ui.MainViewModel
import com.netpulse.debug.ui.components.SectionCard
import com.netpulse.debug.ui.components.StatusPill
import com.netpulse.debug.ui.components.formatTimeMs
import com.netpulse.debug.ui.theme.NetPulseColors

@Composable
fun WebSocketScreen(viewModel: MainViewModel) {
    var url by rememberSaveable { mutableStateOf("wss://ws.postman-echo.com/raw") }
    var headers by rememberSaveable { mutableStateOf("") }
    var outgoingText by rememberSaveable { mutableStateOf("{\"event\":\"ping\",\"source\":\"netpulse\"}") }
    var showHeaders by rememberSaveable { mutableStateOf(false) }

    val status by viewModel.wsStatus.collectAsStateWithLifecycle()
    val logs by viewModel.wsLogs.collectAsStateWithLifecycle()

    val statusColor = when (status) {
        WebSocketStatus.CONNECTED -> NetPulseColors.Emerald
        WebSocketStatus.CONNECTING -> NetPulseColors.Amber
        WebSocketStatus.ERROR -> NetPulseColors.Rose
        WebSocketStatus.DISCONNECTED -> NetPulseColors.TextMuted
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(NetPulseColors.Background)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        SectionCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("WebSocket Console", color = NetPulseColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                StatusPill(status.label.uppercase(), statusColor)
            }

            OutlinedTextField(
                value = url,
                onValueChange = { url = it },
                label = { Text("WebSocket URL (ws:// or wss://)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = NetPulseColors.Cyan,
                    unfocusedBorderColor = NetPulseColors.Border
                )
            )

            if (showHeaders) {
                OutlinedTextField(
                    value = headers,
                    onValueChange = { headers = it },
                    label = { Text("Custom Headers (Key: Value per line)") },
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                FilterChip(
                    selected = showHeaders,
                    onClick = { showHeaders = !showHeaders },
                    label = { Text("Headers", fontSize = 12.sp) }
                )

                val isConnectedOrConnecting =
                    status == WebSocketStatus.CONNECTED || status == WebSocketStatus.CONNECTING
                Button(
                    onClick = {
                        if (isConnectedOrConnecting) {
                            viewModel.disconnectWebSocket()
                        } else {
                            viewModel.connectWebSocket(url, headers)
                        }
                    },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isConnectedOrConnecting) NetPulseColors.Rose else NetPulseColors.Cyan,
                        contentColor = if (isConnectedOrConnecting) Color.White else Color(0xFF04131A)
                    ),
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text(
                        text = if (isConnectedOrConnecting) "Disconnect" else "Connect",
                        fontWeight = FontWeight.Bold
                    )
                }

                IconButton(onClick = { viewModel.clearWebSocketLogs() }, enabled = logs.isNotEmpty()) {
                    Icon(
                        Icons.Default.DeleteSweep,
                        contentDescription = "Clear Logs",
                        tint = if (logs.isNotEmpty()) NetPulseColors.TextSecondary else NetPulseColors.TextMuted
                    )
                }
            }
        }

        // Message Composer
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = outgoingText,
                onValueChange = { outgoingText = it },
                placeholder = { Text("Text or JSON payload...") },
                maxLines = 3,
                modifier = Modifier.weight(1f),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = NetPulseColors.Cyan,
                    unfocusedBorderColor = NetPulseColors.Border,
                    focusedContainerColor = NetPulseColors.Surface,
                    unfocusedContainerColor = NetPulseColors.Surface
                )
            )
            Button(
                onClick = {
                    if (outgoingText.isNotEmpty()) {
                        viewModel.sendWebSocketMessage(outgoingText)
                    }
                },
                enabled = status == WebSocketStatus.CONNECTED,
                colors = ButtonDefaults.buttonColors(
                    containerColor = NetPulseColors.Emerald,
                    contentColor = Color(0xFF031A12)
                ),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 14.dp),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Send")
            }
        }

        // Frame Log Stream
        if (logs.isEmpty()) {
            SectionCard {
                Text("No WebSocket frames yet", color = NetPulseColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                Text(
                    "Connect to any ws:// or wss:// server to inspect real-time handshake status, outgoing frames, and incoming messages.",
                    color = NetPulseColors.TextSecondary,
                    fontSize = 12.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                contentPadding = PaddingValues(bottom = 12.dp)
            ) {
                items(logs, key = { it.id }) { entry ->
                    val kindColor = when (entry.kind) {
                        WsLogKind.SENT -> NetPulseColors.Amber
                        WsLogKind.RECEIVED -> NetPulseColors.Emerald
                        WsLogKind.EVENT -> NetPulseColors.Cyan
                        WsLogKind.ERROR -> NetPulseColors.Rose
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(NetPulseColors.Surface)
                            .border(1.dp, NetPulseColors.Border, RoundedCornerShape(8.dp))
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                StatusPill(entry.kind.label, kindColor)
                                if (entry.byteSize > 0) {
                                    Text("${entry.byteSize}B", color = NetPulseColors.TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                }
                            }
                            Text(
                                text = formatTimeMs(entry.timestampMs),
                                color = NetPulseColors.TextMuted,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        Text(
                            text = entry.payload,
                            color = NetPulseColors.TextPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp
                        )
                    }
                }
            }
        }
    }
}
