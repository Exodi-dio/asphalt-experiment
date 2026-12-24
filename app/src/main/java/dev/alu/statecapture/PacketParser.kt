package dev.alu.statecapture

data class ParsedPacket(
    val protocol: String,
    val srcIp: String,
    val srcPort: Int,
    val dstIp: String,
    val dstPort: Int,
    val length: Int,
    val tcpFlags: Int = 0,
    val dnsQuery: String? = null,
    val tlsSni: String? = null
)

object PacketParser {
    private const val PROTO_TCP = 6
    private const val PROTO_UDP = 17

    fun parseIpv4(data: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        if (((data[0].toInt() ushr 4) and 0x0F) != 4) return null
        val ihl = (data[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null
        val proto = data[9].toInt() and 0xFF
        val srcIp = formatIpv4(data, 12)
        val dstIp = formatIpv4(data, 16)

        return when (proto) {
            PROTO_TCP -> {
                if (length < ihl + 20) return null
                val srcPort = u16(data, ihl)
                val dstPort = u16(data, ihl + 2)
                val dataOffset = ((data[ihl + 12].toInt() ushr 4) and 0x0F) * 4
                val flags = data[ihl + 13].toInt() and 0xFF
                val payloadStart = ihl + dataOffset
                val sni = if (payloadStart < length && (dstPort == 443 || dstPort == 8443)) {
                    extractTlsSni(data, payloadStart, length)
                } else null
                ParsedPacket("TCP", srcIp, srcPort, dstIp, dstPort, length, flags, tlsSni = sni)
            }
            PROTO_UDP -> {
                if (length < ihl + 8) return null
                val srcPort = u16(data, ihl)
                val dstPort = u16(data, ihl + 2)
                val payloadStart = ihl + 8
                val dns = if (payloadStart < length && dstPort == 53) {
                    extractDnsQueryName(data, payloadStart, length)
                } else null
                ParsedPacket("UDP", srcIp, srcPort, dstIp, dstPort, length, dnsQuery = dns)
            }
            else -> ParsedPacket("IP-$proto", srcIp, 0, dstIp, 0, length)
        }
    }

    private fun extractDnsQueryName(data: ByteArray, offset: Int, limit: Int): String? {
        if (limit - offset < 12 || u16(data, offset + 4) < 1) return null
        var pos = offset + 12
        val sb = StringBuilder()
        var steps = 0
        while (pos < limit && steps < 64) {
            steps++
            val labelLen = data[pos].toInt() and 0xFF
            if (labelLen == 0 || (labelLen and 0xC0) == 0xC0) break
            pos++
            if (pos + labelLen > limit) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until labelLen) {
                val c = data[pos + i].toInt() and 0xFF
                if (c < 32 || c > 126) return null
                sb.append(c.toChar())
            }
            pos += labelLen
        }
        return sb.toString().takeIf { it.isNotEmpty() }
    }

    private fun extractTlsSni(data: ByteArray, offset: Int, limit: Int): String? {
        if (limit - offset < 43 || (data[offset].toInt() and 0xFF) != 0x16) return null
        val end = minOf(limit, offset + 5 + u16(data, offset + 3))
        var pos = offset + 5
        if (pos + 4 > end || (data[pos].toInt() and 0xFF) != 0x01) return null
        pos += 38
        if (pos + 1 > end) return null
        pos += 1 + (data[pos].toInt() and 0xFF)
        if (pos + 2 > end) return null
        pos += 2 + u16(data, pos)
        if (pos + 1 > end) return null
        pos += 1 + (data[pos].toInt() and 0xFF)
        if (pos + 2 > end) return null
        val extEnd = minOf(end, pos + 2 + u16(data, pos))
        pos += 2
        while (pos + 4 <= extEnd) {
            val extType = u16(data, pos)
            val extLen = u16(data, pos + 2)
            pos += 4
            if (pos + extLen > extEnd) return null
            if (extType == 0x0000 && extLen >= 5) {
                var sPos = pos + 2
                val sEnd = minOf(pos + extLen, sPos + u16(data, pos))
                while (sPos + 3 <= sEnd) {
                    val nameType = data[sPos].toInt() and 0xFF
                    val nameLen = u16(data, sPos + 1)
                    sPos += 3
                    if (sPos + nameLen > sEnd) return null
                    if (nameType == 0) return String(data, sPos, nameLen, Charsets.US_ASCII).takeIf { it.isNotEmpty() }
                    sPos += nameLen
                }
            }
            pos += extLen
        }
        return null
    }

    private fun formatIpv4(data: ByteArray, offset: Int): String =
        "${data[offset].toInt() and 0xFF}.${data[offset + 1].toInt() and 0xFF}.${data[offset + 2].toInt() and 0xFF}.${data[offset + 3].toInt() and 0xFF}"

    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
}
