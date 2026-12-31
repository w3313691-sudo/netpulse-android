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
import com.netpulse.debug.packet.TcpFlags
import com.netpulse.debug.packet.TransportProtocol
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

class TcpTunnelManager(
    private val vpnService: VpnService,
    private val scope: CoroutineScope,
    private val repository: CaptureRepository,
    private val writeToTun: (ByteArray) -> Unit
) {

    private enum class TcpState {
        CONNECTING,
        SYN_RECEIVED,
        ESTABLISHED,
        FIN_WAIT,
        CLOSED
    }

    private class TcpSession(
        val key: ConnectionKey,
        val appIdentity: AppIdentity,
        @Volatile var state: TcpState,
        @Volatile var clientNextSeq: Long,
        @Volatile var serverSeq: Long,
        @Volatile var lastActiveMs: Long,
        var channel: SocketChannel? = null,
        var readerJob: Job? = null
    )

    private val sessions = ConcurrentHashMap<String, TcpSession>()
    private val ipIdGenerator = AtomicInteger(1000)
    private var cleanupJob: Job? = null

    fun startCleanupLoop() {
        cleanupJob?.cancel()
        cleanupJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                delay(20_000L)
                val now = System.currentTimeMillis()
                val stale = sessions.entries.filter { now - it.value.lastActiveMs > 120_000L }
                for ((id, session) in stale) {
                    closeSession(id, session, sendReset = false)
                }
            }
        }
    }

    fun handleOutbound(packet: ParsedPacket, appIdentity: AppIdentity) {
        if (packet.ipVersion != IpVersion.IPV4) return
        val flags = packet.tcpFlags ?: return
        val key = ConnectionKey(
            protocol = TransportProtocol.TCP,
            localIp = packet.sourceIp,
            localPort = packet.sourcePort,
            remoteIp = packet.destinationIp,
            remotePort = packet.destinationPort
        )

        if (flags.rst) {
            sessions[key.id]?.let { closeSession(key.id, it, sendReset = false) }
            repository.updateConnectionState(key, ConnectionState.RESET)
            return
        }

        if (flags.syn && !flags.ack) {
            sessions[key.id]?.let { closeSession(key.id, it, sendReset = false) }
            startNewSession(key, packet, appIdentity)
            return
        }

        val session = sessions[key.id] ?: run {
            if (!flags.rst) {
                sendTcpControlPacket(
                    key = key,
                    seq = packet.acknowledgmentNumber,
                    ack = packet.sequenceNumber + packet.payloadLength.coerceAtLeast(1),
                    flags = TcpFlags(rst = true, ack = true)
                )
            }
            return
        }

        session.lastActiveMs = System.currentTimeMillis()

        if (session.state == TcpState.SYN_RECEIVED && flags.ack) {
            session.state = TcpState.ESTABLISHED
            repository.updateConnectionState(key, ConnectionState.ESTABLISHED)
            if (session.readerJob == null) {
                session.readerJob = scope.launch(Dispatchers.IO) { readLoop(session) }
            }
        }

        val payload = packet.payload
        if (payload.isNotEmpty() && session.state == TcpState.ESTABLISHED) {
            val expectedSeq = session.clientNextSeq
            if (packet.sequenceNumber == expectedSeq) {
                session.clientNextSeq = expectedSeq + payload.size
                forwardPayloadToRemote(session, payload)
                sendTcpControlPacket(
                    key = key,
                    seq = session.serverSeq,
                    ack = session.clientNextSeq,
                    flags = TcpFlags(ack = true),
                    appIdentity = session.appIdentity,
                    recordInRepo = false
                )
            } else {
                // Re-ACK expected sequence so client retransmits cleanly if out-of-order
                sendTcpControlPacket(
                    key = key,
                    seq = session.serverSeq,
                    ack = session.clientNextSeq,
                    flags = TcpFlags(ack = true),
                    appIdentity = session.appIdentity,
                    recordInRepo = false
                )
            }
        }

        if (flags.fin) {
            if (session.state != TcpState.FIN_WAIT && session.state != TcpState.CLOSED) {
                session.clientNextSeq = (packet.sequenceNumber + payload.size + 1) and 0xFFFFFFFFL
                session.state = TcpState.FIN_WAIT
                sendTcpControlPacket(
                    key = key,
                    seq = session.serverSeq,
                    ack = session.clientNextSeq,
                    flags = TcpFlags(fin = true, ack = true),
                    appIdentity = session.appIdentity,
                    recordInRepo = true
                )
                session.serverSeq = (session.serverSeq + 1) and 0xFFFFFFFFL
                closeSession(key.id, session, sendReset = false)
            }
        }
    }

    private fun startNewSession(
        key: ConnectionKey,
        synPacket: ParsedPacket,
        appIdentity: AppIdentity
    ) {
        val initialServerSeq = ((System.nanoTime() xor key.hashCode().toLong()) and 0x7FFFFFFFL) + 1000L
        val session = TcpSession(
            key = key,
            appIdentity = appIdentity,
            state = TcpState.CONNECTING,
            clientNextSeq = (synPacket.sequenceNumber + 1) and 0xFFFFFFFFL,
            serverSeq = initialServerSeq,
            lastActiveMs = System.currentTimeMillis()
        )
        sessions[key.id] = session

        scope.launch(Dispatchers.IO) {
            var channel: SocketChannel? = null
            try {
                channel = SocketChannel.open()
                channel.configureBlocking(true)
                val socket = channel.socket()
                if (!vpnService.protect(socket)) {
                    throw IllegalStateException("VpnService.protect failed for TCP socket")
                }
                socket.tcpNoDelay = true
                socket.soTimeout = 30_000
                channel.connect(InetSocketAddress(key.remoteIp, key.remotePort))

                if (sessions[key.id] !== session) {
                    runCatching { channel.close() }
                    return@launch
                }

                session.channel = channel
                session.state = TcpState.SYN_RECEIVED
                session.lastActiveMs = System.currentTimeMillis()

                sendTcpControlPacket(
                    key = key,
                    seq = session.serverSeq,
                    ack = session.clientNextSeq,
                    flags = TcpFlags(syn = true, ack = true),
                    mssOption = 1360,
                    appIdentity = session.appIdentity,
                    recordInRepo = true
                )
                session.serverSeq = (session.serverSeq + 1) and 0xFFFFFFFFL
            } catch (_: Exception) {
                runCatching { channel?.close() }
                sendTcpControlPacket(
                    key = key,
                    seq = 0L,
                    ack = session.clientNextSeq,
                    flags = TcpFlags(rst = true, ack = true),
                    appIdentity = session.appIdentity,
                    recordInRepo = true
                )
                closeSession(key.id, session, sendReset = false)
            }
        }
    }

    private fun forwardPayloadToRemote(session: TcpSession, payload: ByteArray) {
        val ch = session.channel ?: return
        scope.launch(Dispatchers.IO) {
            try {
                val buf = ByteBuffer.wrap(payload)
                while (buf.hasRemaining()) {
                    ch.write(buf)
                }
                session.lastActiveMs = System.currentTimeMillis()
            } catch (_: Exception) {
                closeSession(session.key.id, session, sendReset = true)
            }
        }
    }

    private fun readLoop(session: TcpSession) {
        val ch = session.channel ?: return
        val buffer = ByteBuffer.allocate(1360)
        try {
            while (session.state == TcpState.ESTABLISHED && ch.isOpen) {
                buffer.clear()
                val read = try {
                    ch.read(buffer)
                } catch (_: java.net.SocketTimeoutException) {
                    if (System.currentTimeMillis() - session.lastActiveMs > 120_000L) -1 else 0
                }
                if (read == 0) continue
                if (read < 0) break

                session.lastActiveMs = System.currentTimeMillis()
                val data = ByteArray(read)
                buffer.flip()
                buffer.get(data)

                val packetBytes = IpChecksum.buildIpv4TcpPacket(
                    sourceIp = session.key.remoteIp,
                    destinationIp = session.key.localIp,
                    sourcePort = session.key.remotePort,
                    destinationPort = session.key.localPort,
                    sequenceNumber = session.serverSeq,
                    acknowledgmentNumber = session.clientNextSeq,
                    flags = TcpFlags(psh = true, ack = true),
                    payload = data,
                    identification = ipIdGenerator.getAndIncrement() and 0xFFFF
                )
                session.serverSeq = (session.serverSeq + read) and 0xFFFFFFFFL

                IpPacketParser.parse(packetBytes)?.let { parsedReply ->
                    repository.recordPacket(
                        parsed = parsedReply,
                        direction = PacketDirection.INBOUND,
                        uid = session.appIdentity.uid,
                        appName = session.appIdentity.appName,
                        packageName = session.appIdentity.packageName
                    )
                }
                writeToTun(packetBytes)
            }
        } catch (_: Exception) {
            // Remote closed or socket error
        } finally {
            if (session.state == TcpState.ESTABLISHED) {
                session.state = TcpState.FIN_WAIT
                sendTcpControlPacket(
                    key = session.key,
                    seq = session.serverSeq,
                    ack = session.clientNextSeq,
                    flags = TcpFlags(fin = true, ack = true),
                    appIdentity = session.appIdentity,
                    recordInRepo = true
                )
                session.serverSeq = (session.serverSeq + 1) and 0xFFFFFFFFL
            }
            closeSession(session.key.id, session, sendReset = false)
        }
    }

    private fun sendTcpControlPacket(
        key: ConnectionKey,
        seq: Long,
        ack: Long,
        flags: TcpFlags,
        mssOption: Int? = null,
        appIdentity: AppIdentity = UidResolver.UNKNOWN,
        recordInRepo: Boolean = false
    ) {
        val raw = IpChecksum.buildIpv4TcpPacket(
            sourceIp = key.remoteIp,
            destinationIp = key.localIp,
            sourcePort = key.remotePort,
            destinationPort = key.localPort,
            sequenceNumber = seq,
            acknowledgmentNumber = ack,
            flags = flags,
            mssOption = mssOption,
            identification = ipIdGenerator.getAndIncrement() and 0xFFFF
        )
        if (recordInRepo) {
            IpPacketParser.parse(raw)?.let { parsed ->
                repository.recordPacket(
                    parsed = parsed,
                    direction = PacketDirection.INBOUND,
                    uid = appIdentity.uid,
                    appName = appIdentity.appName,
                    packageName = appIdentity.packageName
                )
            }
        }
        writeToTun(raw)
    }

    private fun closeSession(id: String, session: TcpSession, sendReset: Boolean) {
        if (sessions.remove(id, session)) {
            if (sendReset) {
                sendTcpControlPacket(
                    key = session.key,
                    seq = session.serverSeq,
                    ack = session.clientNextSeq,
                    flags = TcpFlags(rst = true, ack = true),
                    appIdentity = session.appIdentity,
                    recordInRepo = true
                )
            }
            session.state = TcpState.CLOSED
            runCatching { session.channel?.close() }
            session.readerJob?.cancel()
            repository.updateConnectionState(session.key, ConnectionState.CLOSED)
        }
    }

    fun closeAll() {
        cleanupJob?.cancel()
        cleanupJob = null
        val snapshot = sessions.values.toList()
        sessions.clear()
        for (session in snapshot) {
            session.state = TcpState.CLOSED
            runCatching { session.channel?.close() }
            session.readerJob?.cancel()
        }
    }
}
