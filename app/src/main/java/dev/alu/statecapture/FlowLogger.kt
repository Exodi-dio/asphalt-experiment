package dev.alu.statecapture

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class FlowRecord(
    val key: String, val protocol: String, val srcIp: String, val srcPort: Int,
    val dstIp: String, val dstPort: Int, val firstSeenMs: Long,
    @Volatile var lastSeenMs: Long, @Volatile var packets: Long = 0,
    @Volatile var bytes: Long = 0, @Volatile var hostname: String? = null,
    @Volatile var tcpFlagsSeen: Int = 0
)

object FlowLogger {
    private val flows = ConcurrentHashMap<String, FlowRecord>()
    private val ipToHost = ConcurrentHashMap<String, String>()
    private val recentEvents = ArrayDeque<String>(250)
    val totalPackets = AtomicLong(0)
    val totalBytes = AtomicLong(0)
    @Volatile var onUpdate: (() -> Unit)? = null

    fun record(packet: ParsedPacket) {
        val now = System.currentTimeMillis()
        totalPackets.incrementAndGet()
        totalBytes.addAndGet(packet.length.toLong())
        val host = packet.tlsSni ?: packet.dnsQuery
        if (!host.isNullOrEmpty() && packet.tlsSni != null) ipToHost[packet.dstIp] = host
        val key = "${packet.protocol}:${packet.dstIp}:${packet.dstPort}"
        val record = flows.compute(key) { _, existing ->
            existing?.apply {
                lastSeenMs = now; packets += 1; bytes += packet.length.toLong()
                tcpFlagsSeen = tcpFlagsSeen or packet.tcpFlags
                if (host != null && hostname == null) hostname = host
            } ?: FlowRecord(key, packet.protocol, packet.srcIp, packet.srcPort, packet.dstIp, packet.dstPort,
                now, now, 1, packet.length.toLong(), host ?: ipToHost[packet.dstIp], packet.tcpFlags)
        }
        if (packet.dnsQuery != null || packet.tlsSni != null || (record != null && record.packets == 1L)) {
            val label = buildString {
                append("${packet.protocol} ${packet.dstIp}:${packet.dstPort}")
                if (packet.dnsQuery != null) append(" [DNS: ${packet.dnsQuery}]")
                if (packet.tlsSni != null) append(" [SNI: ${packet.tlsSni}]")
            }
            synchronized(recentEvents) {
                if (recentEvents.size >= 200) recentEvents.removeFirst()
                recentEvents.addLast(label)
            }
        }
        onUpdate?.invoke()
    }

    fun flowCount(): Int = flows.size
    fun recentSnapshot(): String = synchronized(recentEvents) {
        if (recentEvents.isEmpty()) "No packets captured yet." else recentEvents.joinToString("\n")
    }
    fun clear() {
        flows.clear(); ipToHost.clear(); totalPackets.set(0); totalBytes.set(0)
        synchronized(recentEvents) { recentEvents.clear() }; onUpdate?.invoke()
    }
    fun exportJson(targetFile: File, targetPackage: String): File {
        val root = JSONObject().apply {
            put("targetPackage", targetPackage); put("exportedAtMs", System.currentTimeMillis())
            put("totalFlows", flows.size); put("totalPackets", totalPackets.get()); put("totalBytes", totalBytes.get())
            put("flows", JSONArray().apply {
                flows.values.sortedByDescending { it.lastSeenMs }.forEach { f ->
                    put(JSONObject().apply {
                        put("protocol", f.protocol); put("dstIp", f.dstIp); put("dstPort", f.dstPort)
                        put("hostname", f.hostname ?: JSONObject.NULL); put("packets", f.packets)
                        put("bytes", f.bytes); put("firstSeenMs", f.firstSeenMs); put("lastSeenMs", f.lastSeenMs)
                        put("tcpFlagsSeen", f.tcpFlagsSeen)
                    })
                }
            })
        }
        targetFile.parentFile?.mkdirs(); targetFile.writeText(root.toString(2)); return targetFile
    }
}
