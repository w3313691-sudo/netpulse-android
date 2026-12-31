package com.netpulse.debug

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cable
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netpulse.debug.ui.MainViewModel
import com.netpulse.debug.ui.screens.CaptureScreen
import com.netpulse.debug.ui.screens.DiagnosticsScreen
import com.netpulse.debug.ui.screens.SettingsScreen
import com.netpulse.debug.ui.screens.WebSocketScreen
import com.netpulse.debug.ui.theme.NetPulseColors
import com.netpulse.debug.ui.theme.NetPulseTheme
import com.netpulse.debug.vpn.NetPulseVpnService

private enum class AppTab(val label: String, val icon: ImageVector) {
    CAPTURE("Capture", Icons.Default.Radar),
    DIAGNOSTICS("Diagnostics", Icons.Default.NetworkCheck),
    WEBSOCKET("WebSocket", Icons.Default.Cable),
    SETTINGS("Settings", Icons.Default.Settings)
}

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            NetPulseVpnService.start(this)
        } else {
            Toast.makeText(this, "VPN permission is required to capture traffic", Toast.LENGTH_SHORT).show()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        prepareAndStartVpn()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        )
        setContent {
            NetPulseTheme {
                NetPulseRoot(
                    viewModel = viewModel,
                    onToggleVpn = { start ->
                        if (start) {
                            requestNotificationThenStartVpn()
                        } else {
                            NetPulseVpnService.stop(this)
                        }
                    },
                    onExportPcap = { exportAndSharePcap() }
                )
            }
        }
    }

    private fun requestNotificationThenStartVpn() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        prepareAndStartVpn()
    }

    private fun prepareAndStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            NetPulseVpnService.start(this)
        }
    }

    private fun exportAndSharePcap() {
        viewModel.exportPcapShareIntent { result ->
            result.onSuccess { (shareIntent, count) ->
                if (count == 0) {
                    Toast.makeText(this, "No packets to export", Toast.LENGTH_SHORT).show()
                } else {
                    startActivity(Intent.createChooser(shareIntent, "Export PCAP ($count packets)"))
                }
            }.onFailure { err ->
                Toast.makeText(this, "Export failed: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NetPulseRoot(
    viewModel: MainViewModel,
    onToggleVpn: (Boolean) -> Unit,
    onExportPcap: () -> Unit
) {
    var activeTab by rememberSaveable { mutableStateOf(AppTab.CAPTURE) }
    val stats by viewModel.stats.collectAsStateWithLifecycle()

    Scaffold(
        containerColor = NetPulseColors.Background,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "NetPulse Debug",
                        fontWeight = FontWeight.Bold,
                        color = NetPulseColors.TextPrimary
                    )
                },
                actions = {
                    if (activeTab == AppTab.CAPTURE) {
                        IconButton(
                            onClick = onExportPcap,
                            enabled = stats.totalPackets > 0
                        ) {
                            Icon(
                                Icons.Default.FileDownload,
                                contentDescription = "Export PCAP",
                                tint = if (stats.totalPackets > 0) NetPulseColors.Cyan else NetPulseColors.TextMuted
                            )
                        }
                        IconButton(
                            onClick = { viewModel.clearCapture() },
                            enabled = stats.totalPackets > 0
                        ) {
                            Icon(
                                Icons.Default.DeleteSweep,
                                contentDescription = "Clear Capture",
                                tint = if (stats.totalPackets > 0) NetPulseColors.TextSecondary else NetPulseColors.TextMuted
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = NetPulseColors.Surface
                )
            )
        },
        bottomBar = {
            NavigationBar(containerColor = NetPulseColors.Surface) {
                AppTab.entries.forEach { tab ->
                    NavigationBarItem(
                        selected = activeTab == tab,
                        onClick = { activeTab = tab },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = NetPulseColors.Cyan,
                            selectedTextColor = NetPulseColors.Cyan,
                            indicatorColor = NetPulseColors.Cyan.copy(alpha = 0.14f),
                            unselectedIconColor = NetPulseColors.TextSecondary,
                            unselectedTextColor = NetPulseColors.TextSecondary
                        )
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            when (activeTab) {
                AppTab.CAPTURE -> CaptureScreen(
                    viewModel = viewModel,
                    onToggleVpn = onToggleVpn
                )
                AppTab.DIAGNOSTICS -> DiagnosticsScreen(viewModel = viewModel)
                AppTab.WEBSOCKET -> WebSocketScreen(viewModel = viewModel)
                AppTab.SETTINGS -> SettingsScreen(
                    viewModel = viewModel,
                    onExportPcap = onExportPcap
                )
            }
        }
    }
}
