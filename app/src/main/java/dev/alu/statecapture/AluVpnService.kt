package dev.alu.statecapture

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.io.File
import java.io.FileInputStream
import java.util.concurrent.atomic.AtomicBoolean

class AluVpnService : VpnService() {
    private var vpnInterface: ParcelFileDescriptor? = null
    private var captureThread: Thread? = null
    private var pcapWriter: PcapWriter? = null
    private val running = AtomicBoolean(false)

    companion object {
        const val ACTION_START = "dev.alu.statecapture.ACTION_START"
        const val ACTION_STOP = "dev.alu.statecapture.ACTION_STOP"
        const val EXTRA_PACKAGE = "extra_package"
        @Volatile var isRunning: Boolean = false; private set
        @Volatile var latestPcapFile: File? = null; private set
        @Volatile var activePackage: String = "com.gameloft.android.ANMP.GloftA9HM"; private set
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopCapture(); stopSelf(); return START_NOT_STICKY }
        intent?.getStringExtra(EXTRA_PACKAGE)?.trim()?.takeIf { it.isNotEmpty() }?.let { activePackage = it }
        startForeground(1, buildNotification())
        startCapture(activePackage)
        return START_STICKY
    }

    private fun startCapture(targetPackage: String) {
        if (running.getAndSet(true)) return
        isRunning = true
        val builder = Builder().setSession("ALU State Capture").setMtu(1500)
            .addAddress("10.120.0.1", 32).addRoute("0.0.0.0", 0).addDnsServer("8.8.8.8")
        runCatching { builder.addAllowedApplication(targetPackage) }
        vpnInterface = runCatching { builder.establish() }.getOrNull() ?: run { stopCapture(); stopSelf(); return }
        val pcapFile = File(File(getExternalFilesDir(null) ?: filesDir, "captures"), "alu_${System.currentTimeMillis()}.pcap")
        latestPcapFile = pcapFile
        pcapWriter = runCatching { PcapWriter(pcapFile) }.getOrNull()
        captureThread = Thread({
            val fd = vpnInterface ?: return@Thread
            val input = FileInputStream(fd.fileDescriptor)
            val buffer = ByteArray(32767)
            try {
                while (running.get()) {
                    val len = input.read(buffer)
                    if (len > 0) {
                        pcapWriter?.writePacket(buffer, len)
                        PacketParser.parseIpv4(buffer, len)?.let { FlowLogger.record(it) }
                    } else if (len < 0) break
                }
            } catch (_: Exception) { } finally { runCatching { input.close() }; stopCapture() }
        }, "alu-vpn-reader").also { it.start() }
    }

    private fun stopCapture() {
        running.set(false); isRunning = false
        runCatching { vpnInterface?.close() }; vpnInterface = null
        runCatching { pcapWriter?.close() }; pcapWriter = null; captureThread = null
    }

    private fun buildNotification(): Notification {
        val channelId = getString(R.string.notification_channel)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(channelId, "ALU State Capture", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val pi = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, channelId)
            .setSmallIcon(android.R.drawable.ic_menu_info_details)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText("Target: $activePackage").setContentIntent(pi).setOngoing(true).build()
    }

    override fun onDestroy() { stopCapture(); super.onDestroy() }
}
