package com.netpulse.debug.packet

object HttpPreviewParser {

    private val httpMethods = setOf(
        "GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "CONNECT "
    )

    fun parse(payload: ByteArray): HttpPreviewInfo? {
        if (payload.size < 12) return null
        val previewLen = payload.size.coerceAtMost(2048)
        val text = String(payload, 0, previewLen, Charsets.ISO_8859_1)
        val lines = text.split("\r\n", "\n")
        val firstLine = lines.firstOrNull()?.trim() ?: return null

        val isRequest = httpMethods.any { firstLine.startsWith(it) } && firstLine.contains("HTTP/")
        val isResponse = firstLine.startsWith("HTTP/1.") || firstLine.startsWith("HTTP/2")
        if (!isRequest && !isResponse) return null

        var host: String? = null
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isBlank()) break
            if (line.startsWith("Host:", ignoreCase = true)) {
                host = line.substringAfter(':').trim()
                break
            }
        }

        return HttpPreviewInfo(
            isRequest = isRequest,
            summaryLine = firstLine.take(120),
            host = host
        )
    }
}
