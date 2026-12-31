package com.netpulse.debug.diagnostics

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

enum class PingMode(val label: String) {
    TCP_CONNECT("TCP Ping"),
    ICMP("ICMP Ping")
}

data class PingProbeResult(
    val sequence: Int,
    val targetHost: String,
    val resolvedIp: String?,
    val rttMs: Double?,
    val ttl: Int? = null,
    val success: Boolean,
    val detail: String
)

object PingEngine {

    private val timeRegex = Regex("""time[=<]([\d.]+)\s*ms""")
    private val ttlRegex = Regex("""ttl=(\d+)""", RegexOption.IGNORE_CASE)

    fun runPing(
        host: String,
        mode: PingMode,
        port: Int = 443,
        count: Int = 6,
        intervalMs: Long = 700L
    ): Flow<PingProbeResult> = flow {
        val target = host.trim()
        val resolvedIp = runCatching { InetAddress.getByName(target).hostAddress }.getOrNull()
        if (resolvedIp == null) {
            emit(
                PingProbeResult(
                    sequence = 1,
                    targetHost = target,
                    resolvedIp = null,
                    rttMs = null,
                    success = false,
                    detail = "DNS resolution failed for $target"
                )
            )
            return@flow
        }

        for (seq in 1..count) {
            if (!currentCoroutineContext().isActive) break
            val result = when (mode) {
                PingMode.TCP_CONNECT -> probeTcp(seq, target, resolvedIp, port)
                PingMode.ICMP -> probeIcmp(seq, target, resolvedIp)
            }
            emit(result)
            if (seq < count) {
                delay(intervalMs)
            }
        }
    }.flowOn(Dispatchers.IO)

    private fun probeTcp(
        seq: Int,
        host: String,
        ip: String,
        port: Int
    ): PingProbeResult {
        val startNs = System.nanoTime()
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), 2500)
            }
            val rttMs = (System.nanoTime() - startNs) / 1_000_000.0
            PingProbeResult(
                sequence = seq,
                targetHost = host,
                resolvedIp = ip,
                rttMs = rttMs,
                success = true,
                detail = "Connected to $ip:$port in ${"%.1f".format(rttMs)} ms"
            )
        } catch (ex: Exception) {
            PingProbeResult(
                sequence = seq,
                targetHost = host,
                resolvedIp = ip,
                rttMs = null,
                success = false,
                detail = ex.message ?: "TCP connect failed"
            )
        }
    }

    private fun probeIcmp(
        seq: Int,
        host: String,
        ip: String
    ): PingProbeResult {
        return try {
            val process = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "2", ip)
                .redirectErrorStream(true)
                .start()
            val output = BufferedReader(InputStreamReader(process.inputStream)).use { it.readText() }
            val exitCode = process.waitFor()
            val rtt = timeRegex.find(output)?.groupValues?.getOrNull(1)?.toDoubleOrNull()
            val ttl = ttlRegex.find(output)?.groupValues?.getOrNull(1)?.toIntOrNull()
            if (exitCode == 0 && rtt != null) {
                PingProbeResult(
                    sequence = seq,
                    targetHost = host,
                    resolvedIp = ip,
                    rttMs = rtt,
                    ttl = ttl,
                    success = true,
                    detail = "ICMP reply from $ip: ttl=${ttl ?: "-"} time=${"%.1f".format(rtt)} ms"
                )
            } else {
                PingProbeResult(
                    sequence = seq,
                    targetHost = host,
                    resolvedIp = ip,
                    rttMs = null,
                    success = false,
                    detail = output.lines().firstOrNull { it.isNotBlank() } ?: "Request timed out"
                )
            }
        } catch (ex: Exception) {
            PingProbeResult(
                sequence = seq,
                targetHost = host,
                resolvedIp = ip,
                rttMs = null,
                success = false,
                detail = "ICMP unavailable (${ex.message ?: "error"}); try TCP Ping"
            )
        }
    }
}
