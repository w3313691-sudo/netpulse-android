package com.netpulse.debug.diagnostics

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

enum class WebSocketStatus(val label: String) {
    DISCONNECTED("Disconnected"),
    CONNECTING("Connecting"),
    CONNECTED("Connected"),
    ERROR("Error")
}

enum class WsLogKind(val label: String) {
    SENT("TX"),
    RECEIVED("RX"),
    EVENT("SYS"),
    ERROR("ERR")
}

data class WebSocketLogEntry(
    val id: Long,
    val timestampMs: Long,
    val kind: WsLogKind,
    val payload: String,
    val byteSize: Int = payload.toByteArray().size
)

class WebSocketClientManager {

    private val client = OkHttpClient.Builder()
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .pingInterval(25, TimeUnit.SECONDS)
        .build()

    private val idGen = AtomicLong(1L)
    private var activeSocket: WebSocket? = null

    private val _status = MutableStateFlow(WebSocketStatus.DISCONNECTED)
    val status: StateFlow<WebSocketStatus> = _status.asStateFlow()

    private val _logs = MutableStateFlow<List<WebSocketLogEntry>>(emptyList())
    val logs: StateFlow<List<WebSocketLogEntry>> = _logs.asStateFlow()

    fun connect(url: String, customHeaders: Map<String, String> = emptyMap()) {
        disconnect(quiet = true)
        val trimmedUrl = url.trim()
        if (!trimmedUrl.startsWith("ws://") && !trimmedUrl.startsWith("wss://")) {
            _status.value = WebSocketStatus.ERROR
            appendLog(WsLogKind.ERROR, "URL must start with ws:// or wss://")
            return
        }

        _status.value = WebSocketStatus.CONNECTING
        appendLog(WsLogKind.EVENT, "Connecting to $trimmedUrl ...")

        val reqBuilder = Request.Builder().url(trimmedUrl)
        for ((k, v) in customHeaders) {
            if (k.isNotBlank()) reqBuilder.addHeader(k.trim(), v.trim())
        }

        activeSocket = client.newWebSocket(reqBuilder.build(), object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                _status.value = WebSocketStatus.CONNECTED
                val proto = response.header("Sec-WebSocket-Protocol")
                val protoSuffix = if (proto != null) " (subprotocol: $proto)" else ""
                appendLog(WsLogKind.EVENT, "Connected [HTTP ${response.code}]$protoSuffix")
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                appendLog(WsLogKind.RECEIVED, text, text.toByteArray().size)
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                appendLog(WsLogKind.RECEIVED, "[binary ${bytes.size}B] ${bytes.hex()}", bytes.size)
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                appendLog(WsLogKind.EVENT, "Closing ($code): ${reason.ifBlank { "no reason" }}")
                webSocket.close(1000, null)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                _status.value = WebSocketStatus.DISCONNECTED
                appendLog(WsLogKind.EVENT, "Closed ($code)")
                if (activeSocket === webSocket) activeSocket = null
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                _status.value = WebSocketStatus.ERROR
                val codeInfo = response?.let { " [HTTP ${it.code}]" } ?: ""
                appendLog(WsLogKind.ERROR, "Failure$codeInfo: ${t.message ?: t.javaClass.simpleName}")
                if (activeSocket === webSocket) activeSocket = null
            }
        })
    }

    fun sendMessage(text: String): Boolean {
        val sock = activeSocket ?: return false
        val sent = sock.send(text)
        if (sent) {
            appendLog(WsLogKind.SENT, text, text.toByteArray().size)
        } else {
            appendLog(WsLogKind.ERROR, "Failed to enqueue message (socket closing/full)")
        }
        return sent
    }

    fun disconnect(quiet: Boolean = false) {
        activeSocket?.let { sock ->
            sock.close(1000, "User disconnected")
            activeSocket = null
        }
        _status.value = WebSocketStatus.DISCONNECTED
        if (!quiet) {
            appendLog(WsLogKind.EVENT, "Disconnected")
        }
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }

    private fun appendLog(kind: WsLogKind, payload: String, byteSize: Int = 0) {
        val entry = WebSocketLogEntry(
            id = idGen.getAndIncrement(),
            timestampMs = System.currentTimeMillis(),
            kind = kind,
            payload = payload,
            byteSize = byteSize
        )
        _logs.update { current ->
            (listOf(entry) + current).take(500)
        }
    }
}
