package com.netpulse.debug.packet

import java.io.ByteArrayOutputStream
import java.net.InetAddress

object DnsPacketParser {

    fun buildQuery(
        domain: String,
        recordType: DnsRecordType,
        transactionId: Int = (System.nanoTime() and 0xFFFF).toInt(),
        recursionDesired: Boolean = true
    ): ByteArray {
        val out = ByteArrayOutputStream(64)
        // Header (12 bytes)
        out.write((transactionId ushr 8) and 0xFF)
        out.write(transactionId and 0xFF)
        val flags = if (recursionDesired) 0x0100 else 0x0000
        out.write((flags ushr 8) and 0xFF)
        out.write(flags and 0xFF)
        // QDCOUNT = 1
        out.write(0x00)
        out.write(0x01)
        // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)

        // QNAME
        val labels = domain.trim().trimEnd('.').split('.').filter { it.isNotEmpty() }
        for (label in labels) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            val len = bytes.size.coerceAtMost(63)
            out.write(len)
            out.write(bytes, 0, len)
        }
        out.write(0x00)

        // QTYPE
        out.write((recordType.code ushr 8) and 0xFF)
        out.write(recordType.code and 0xFF)
        // QCLASS = IN (1)
        out.write(0x00)
        out.write(0x01)

        return out.toByteArray()
    }

    fun parse(data: ByteArray): DnsMessage? {
        if (data.size < 12) return null

        val txId = uint16(data, 0)
        val flags = uint16(data, 2)
        val isResponse = (flags and 0x8000) != 0
        val opcode = (flags ushr 11) and 0x0F
        val isAuthoritative = (flags and 0x0400) != 0
        val isTruncated = (flags and 0x0200) != 0
        val recursionDesired = (flags and 0x0100) != 0
        val recursionAvailable = (flags and 0x0080) != 0
        val rcode = flags and 0x000F

        val qdCount = uint16(data, 4)
        val anCount = uint16(data, 6)
        val nsCount = uint16(data, 8)
        val arCount = uint16(data, 10)

        var offset = 12
        val questions = ArrayList<DnsQuestion>(qdCount.coerceAtMost(16))
        repeat(qdCount) {
            val (name, nextOffset) = readName(data, offset) ?: return null
            if (nextOffset + 4 > data.size) return null
            val qType = DnsRecordType.fromCode(uint16(data, nextOffset))
            val qClass = uint16(data, nextOffset + 2)
            questions += DnsQuestion(name = name, type = qType, qClass = qClass)
            offset = nextOffset + 4
        }

        val (answers, afterAn) = readResourceRecords(data, offset, anCount)
        val (authorities, afterNs) = readResourceRecords(data, afterAn, nsCount)
        val (additionals, _) = readResourceRecords(data, afterNs, arCount)

        return DnsMessage(
            transactionId = txId,
            isResponse = isResponse,
            opcode = opcode,
            rcode = rcode,
            isAuthoritative = isAuthoritative,
            isTruncated = isTruncated,
            recursionDesired = recursionDesired,
            recursionAvailable = recursionAvailable,
            questions = questions,
            answers = answers,
            authorities = authorities,
            additionals = additionals
        )
    }

    private fun readResourceRecords(
        data: ByteArray,
        startOffset: Int,
        count: Int
    ): Pair<List<DnsRecord>, Int> {
        val list = ArrayList<DnsRecord>(count.coerceAtMost(32))
        var offset = startOffset
        for (i in 0 until count) {
            if (offset >= data.size) break
            val (name, afterName) = readName(data, offset) ?: break
            if (afterName + 10 > data.size) break
            val typeCode = uint16(data, afterName)
            val recordType = DnsRecordType.fromCode(typeCode)
            val ttl = uint32(data, afterName + 4)
            val rdLength = uint16(data, afterName + 8)
            val rdataOffset = afterName + 10
            if (rdataOffset + rdLength > data.size) break

            val value = parseRdata(data, rdataOffset, rdLength, recordType)
            list += DnsRecord(
                name = name,
                type = recordType,
                ttlSeconds = ttl,
                value = value
            )
            offset = rdataOffset + rdLength
        }
        return list to offset
    }

    private fun parseRdata(
        data: ByteArray,
        offset: Int,
        length: Int,
        type: DnsRecordType
    ): String {
        return when (type) {
            DnsRecordType.A -> {
                if (length == 4) {
                    "${data[offset].toInt() and 0xFF}.${data[offset + 1].toInt() and 0xFF}." +
                        "${data[offset + 2].toInt() and 0xFF}.${data[offset + 3].toInt() and 0xFF}"
                } else {
                    hexSnippet(data, offset, length)
                }
            }
            DnsRecordType.AAAA -> {
                if (length == 16) {
                    runCatching {
                        InetAddress.getByAddress(data.copyOfRange(offset, offset + 16)).hostAddress
                    }.getOrNull() ?: hexSnippet(data, offset, length)
                } else {
                    hexSnippet(data, offset, length)
                }
            }
            DnsRecordType.NS, DnsRecordType.CNAME, DnsRecordType.PTR -> {
                readName(data, offset)?.first ?: hexSnippet(data, offset, length)
            }
            DnsRecordType.MX -> {
                if (length >= 3) {
                    val pref = uint16(data, offset)
                    val exchange = readName(data, offset + 2)?.first ?: ""
                    "$pref $exchange"
                } else {
                    hexSnippet(data, offset, length)
                }
            }
            DnsRecordType.TXT -> {
                val sb = StringBuilder()
                var pos = offset
                val end = offset + length
                while (pos < end) {
                    val txtLen = data[pos].toInt() and 0xFF
                    pos++
                    if (pos + txtLen > end) break
                    if (sb.isNotEmpty()) sb.append(' ')
                    sb.append(String(data, pos, txtLen, Charsets.UTF_8))
                    pos += txtLen
                }
                sb.toString()
            }
            DnsRecordType.SRV -> {
                if (length >= 7) {
                    val priority = uint16(data, offset)
                    val weight = uint16(data, offset + 2)
                    val port = uint16(data, offset + 4)
                    val target = readName(data, offset + 6)?.first ?: ""
                    "$priority $weight $port $target"
                } else {
                    hexSnippet(data, offset, length)
                }
            }
            DnsRecordType.SOA -> {
                val mname = readName(data, offset)
                if (mname != null) {
                    val rname = readName(data, mname.second)
                    if (rname != null && rname.second + 20 <= offset + length) {
                        val serial = uint32(data, rname.second)
                        "${mname.first} ${rname.first} (serial $serial)"
                    } else {
                        mname.first
                    }
                } else {
                    hexSnippet(data, offset, length)
                }
            }
            else -> hexSnippet(data, offset, length)
        }
    }

    internal fun readName(data: ByteArray, startOffset: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var offset = startOffset
        var jumped = false
        var endOffset = startOffset
        var steps = 0

        while (offset < data.size && steps < 128) {
            steps++
            val len = data[offset].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endOffset = offset + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= data.size) return null
                val ptr = ((len and 0x3F) shl 8) or (data[offset + 1].toInt() and 0xFF)
                if (!jumped) endOffset = offset + 2
                jumped = true
                offset = ptr
            } else {
                offset++
                if (offset + len > data.size) return null
                labels += String(data, offset, len, Charsets.UTF_8)
                offset += len
                if (!jumped) endOffset = offset
            }
        }
        val name = if (labels.isEmpty()) "." else labels.joinToString(".")
        return name to endOffset
    }

    private fun hexSnippet(data: ByteArray, offset: Int, length: Int): String {
        val max = length.coerceAtMost(24)
        return (0 until max).joinToString("") { "%02x".format(data[offset + it].toInt() and 0xFF) } +
            if (length > max) "..." else ""
    }

    private fun uint16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun uint32(buf: ByteArray, offset: Int): Long =
        ((buf[offset].toLong() and 0xFF) shl 24) or
            ((buf[offset + 1].toLong() and 0xFF) shl 16) or
            ((buf[offset + 2].toLong() and 0xFF) shl 8) or
            (buf[offset + 3].toLong() and 0xFF)
}
