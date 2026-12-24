package dev.alu.statecapture

import java.io.BufferedOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PcapWriter(file: File) : Closeable {
    private val out: BufferedOutputStream
    init {
        file.parentFile?.mkdirs()
        out = BufferedOutputStream(FileOutputStream(file))
        val h = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        h.putInt(0xa1b2c3d4.toInt()).putShort(2).putShort(4).putInt(0).putInt(0).putInt(65535).putInt(101)
        out.write(h.array())
    }
    @Synchronized fun writePacket(packet: ByteArray, length: Int) {
        val nowMs = System.currentTimeMillis()
        val r = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        r.putInt((nowMs / 1000L).toInt()).putInt(((nowMs % 1000L) * 1000L).toInt()).putInt(length).putInt(length)
        out.write(r.array()); out.write(packet, 0, length)
    }
    @Synchronized override fun close() { runCatching { out.flush() }; runCatching { out.close() } }
}
