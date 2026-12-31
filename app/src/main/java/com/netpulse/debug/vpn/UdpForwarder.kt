package com.netpulse.debug.vpn

import android.net.VpnService
import com.netpulse.debug.data.CaptureRepository
import com.netpulse.debug.data.ConnectionKey
import com.netpulse.debug.data.ConnectionState
import com.netpulse.debug.packet.IpChecksum
import com.netpulse.debug.packet.IpPacketParser
import com.netpulse.debug.packet.IpVersion
import com.netpulse.debug.packet.PacketDirection
import com.netpulse.debug.packet.ParsedPacket
import com.netpulse.debug.packet.TransportProtocol
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap

class UdpForwarder(
    private val vpnService: VpnService,
    private val scope: CoroutineScope,
    private val repository: CaptureRepository,
    private val writeToTun: (ByteArray) -> Unit
) {

    private data class UdpFlow(
        val key: ConnectionKey,
        val socket: DatagramSocket,
        val appIdentity: AppIdentity,
        @Volatile var lastActiveMs: Long,
        var readerJob: Job? = null
    )

    private val flows = ConcurrentHashMap<String, UdpFlow>()
    private var cleanupJob: Job? = null

    fun startCleanupLoop() {
        cleanupJob?.cancel()
        cleanupJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                delay(15_000L)
                val now = System.currentTimeMillis()
                val expired = flows.entries.filter { now - it.value.lastActiveMs > 60_000L }
                for ((id, flow) in expired) {
                    closeFlow(id, flow)
                }
            }
        }
    }

    fun handleOutbound(packet: ParsedPacket, appIdentity: AppIdentity) {
        if (packet.ipVersion != IpVersion.IPV4) return
        val key = ConnectionKey(
            protocol = TransportProtocol.UDP,
            localIp = packet.sourceIp,
            localPort = packet.sourcePort,
            remoteIp = packet.destinationIp,
            remotePort = packet.destinationPort
        )

        val flow = flows[key.id] ?: createFlow(key, appIdentity) ?: return
        flow.lastActiveMs = System.currentTimeMillis()

        val payload = packet.payload
        if (payload.isEmpty()) return

        scope.launch(Dispatchers.IO) {
            runCatching {
                val targetAddr = InetAddress.getByName(key.remoteIp)
                val dp = DatagramPacket(payload, payload.size, targetAddr, key.remotePort)
                flow.socket.send(dp)
            }.onFailure {
                closeFlow(key.id, flow)
            }
        }
    }

    private fun createFlow(key: ConnectionKey, appIdentity: AppIdentity): UdpFlow? {
        return runCatching {
            val socket = DatagramSocket()
            if (!vpnService.protect(socket)) {
                socket.close()
                return null
            }
            socket.soTimeout = 30_000
            val flow = UdpFlow(
                key = key,
                socket = socket,
                appIdentity = appIdentity,
                lastActiveMs = System.currentTimeMillis()
            )
            val existing = flows.putIfAbsent(key.id, flow)
            if (existing != null) {
                socket.close()
                return existing
            }
            flow.readerJob = scope.launch(Dispatchers.IO) {
                readLoop(flow)
            }
            flow
        }.getOrNull()
    }

    private fun readLoop(flow: UdpFlow) {
        val buf = ByteArray(4096)
        val dp = DatagramPacket(buf, buf.size)
        try {
            while (!flow.socket.isClosed) {
                try {
                    flow.socket.receive(dp)
                } catch (_: SocketTimeoutException) {
                    if (System.currentTimeMillis() - flow.lastActiveMs > 60_000L) {
                        break
                    }
                    continue
                }
                val len = dp.length
                if (len <= 0) continue
                flow.lastActiveMs = System.currentTimeMillis()

                val payload = buf.copyOf(len)
                val rawIp = IpChecksum.buildIpv4UdpPacket(
                    sourceIp = flow.key.remoteIp,
                    destinationIp = flow.key.localIp,
                    sourcePort = flow.key.remotePort,
                    destinationPort = flow.key.localPort,
                    payload = payload
                )

                IpPacketParser.parse(rawIp)?.let { parsedReply ->
                    repository.recordPacket(
                        parsed = parsedReply,
                        direction = PacketDirection.INBOUND,
                        uid = flow.appIdentity.uid,
                        appName = flow.appIdentity.appName,
                        packageName = flow.appIdentity.packageName
                    )
                }
                writeToTun(rawIp)
            }
        } catch (_: Exception) {
            // Socket closed or terminated
        } finally {
            closeFlow(flow.key.id, flow)
        }
    }

    private fun closeFlow(id: String, flow: UdpFlow) {
        if (flows.remove(id, flow)) {
            runCatching { flow.socket.close() }
            flow.readerJob?.cancel()
            repository.updateConnectionState(flow.key, ConnectionState.CLOSED)
        }
    }

    fun closeAll() {
        cleanupJob?.cancel()
        cleanupJob = null
        val snapshot = flows.values.toList()
        flows.clear()
        for (flow in snapshot) {
            runCatching { flow.socket.close() }
            flow.readerJob?.cancel()
        }
    }
}
