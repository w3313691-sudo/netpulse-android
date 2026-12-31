package com.netpulse.debug.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.netpulse.debug.MainActivity
import com.netpulse.debug.NetPulseApp
import com.netpulse.debug.R
import com.netpulse.debug.packet.IpPacketParser
import com.netpulse.debug.packet.PacketDirection
import com.netpulse.debug.packet.TransportProtocol
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer

class NetPulseVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnJob: Job? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var tunOutput: FileOutputStream? = null
    private val writeLock = Any()

    private var udpForwarder: UdpForwarder? = null
    private var tcpTunnelManager: TcpTunnelManager? = null
    private lateinit var uidResolver: UidResolver

    override fun onCreate() {
        super.onCreate()
        uidResolver = UidResolver(applicationContext)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopCapture()
            return START_NOT_STICKY
        }

        startForeground(NOTIFICATION_ID, buildNotification())
        if (vpnJob == null) {
            startCapture()
        }
        return START_STICKY
    }

    private fun startCapture() {
        val repo = NetPulseApp.repository
        val dnsServer = repo.settings.value.dnsServer.ifBlank { "8.8.8.8" }

        val tun = runCatching {
            Builder()
                .setSession("NetPulse Capture")
                .setMtu(1500)
                .addAddress("10.120.0.1", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(dnsServer)
                .addDisallowedApplication(packageName)
                .establish()
        }.getOrElse { ex ->
            repo.setCapturing(false, "Failed to establish VPN: ${ex.message}")
            stopSelf()
            return
        }

        if (tun == null) {
            repo.setCapturing(false, "VPN permission denied or revoked")
            stopSelf()
            return
        }

        tunInterface = tun
        tunOutput = FileOutputStream(tun.fileDescriptor)
        val tunInput = FileInputStream(tun.fileDescriptor)

        val writeToTun: (ByteArray) -> Unit = { packetBytes ->
            synchronized(writeLock) {
                runCatching {
                    tunOutput?.write(packetBytes)
                }
            }
        }

        udpForwarder = UdpForwarder(this, serviceScope, repo, writeToTun).also {
            it.startCleanupLoop()
        }
        tcpTunnelManager = TcpTunnelManager(this, serviceScope, repo, writeToTun).also {
            it.startCleanupLoop()
        }

        repo.setCapturing(true, null)

        vpnJob = serviceScope.launch {
            val packetBuffer = ByteBuffer.allocate(32767)
            val rawArray = packetBuffer.array()
            try {
                while (isActive) {
                    val length = tunInput.read(rawArray)
                    if (length < 0) break
                    if (length == 0) continue

                    val parsed = IpPacketParser.parse(rawArray, length) ?: continue
                    val identity = uidResolver.resolve(
                        protocol = parsed.protocol,
                        localIp = parsed.sourceIp,
                        localPort = parsed.sourcePort,
                        remoteIp = parsed.destinationIp,
                        remotePort = parsed.destinationPort
                    )

                    repo.recordPacket(
                        parsed = parsed,
                        direction = PacketDirection.OUTBOUND,
                        uid = identity.uid,
                        appName = identity.appName,
                        packageName = identity.packageName
                    )

                    when (parsed.protocol) {
                        TransportProtocol.UDP -> udpForwarder?.handleOutbound(parsed, identity)
                        TransportProtocol.TCP -> tcpTunnelManager?.handleOutbound(parsed, identity)
                        else -> Unit
                    }
                }
            } catch (_: Exception) {
                // Stream closed during shutdown
            } finally {
                repo.setCapturing(false, null)
            }
        }
    }

    private fun stopCapture() {
        vpnJob?.cancel()
        vpnJob = null
        udpForwarder?.closeAll()
        udpForwarder = null
        tcpTunnelManager?.closeAll()
        tcpTunnelManager = null
        runCatching { tunOutput?.close() }
        tunOutput = null
        runCatching { tunInterface?.close() }
        tunInterface = null
        NetPulseApp.repository.setCapturing(false, null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopCapture()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopCapture()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_notification_channel_desc)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, NetPulseVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("NetPulse Capture Active")
            .setContentText("Inspecting device TCP/UDP/DNS traffic locally")
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Stop", stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "com.netpulse.debug.ACTION_START_VPN"
        const val ACTION_STOP = "com.netpulse.debug.ACTION_STOP_VPN"
        private const val CHANNEL_ID = "netpulse_vpn_channel"
        private const val NOTIFICATION_ID = 4041

        fun start(context: Context) {
            val intent = Intent(context, NetPulseVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, NetPulseVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}
