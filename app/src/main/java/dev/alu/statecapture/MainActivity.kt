package dev.alu.statecapture

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import dev.alu.statecapture.databinding.ActivityMainBinding
import java.io.File

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) startVpnService()
            else Toast.makeText(this, "VPN permission denied", Toast.LENGTH_SHORT).show()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        binding.toggleBtn.setOnClickListener { if (AluVpnService.isRunning) stopVpnService() else requestAndStartVpn() }
        binding.clearBtn.setOnClickListener { FlowLogger.clear(); updateUi() }
        binding.exportJsonBtn.setOnClickListener {
            val out = File(File(getExternalFilesDir(null) ?: filesDir, "captures"), "alu_flows_${System.currentTimeMillis()}.json")
            val pkg = binding.packageInput.text?.toString()?.trim().orEmpty().ifEmpty { getString(R.string.default_target_package) }
            FlowLogger.exportJson(out, pkg)
            Toast.makeText(this, "Saved JSON: ${out.absolutePath}", Toast.LENGTH_LONG).show()
        }
        binding.exportPcapBtn.setOnClickListener {
            val pcap = AluVpnService.latestPcapFile
            if (pcap != null && pcap.exists()) Toast.makeText(this, "PCAP: ${pcap.absolutePath}", Toast.LENGTH_LONG).show()
            else Toast.makeText(this, "No PCAP recorded yet", Toast.LENGTH_SHORT).show()
        }
        FlowLogger.onUpdate = { runOnUiThread { updateUi() } }
        updateUi()
    }

    private fun requestAndStartVpn() {
        val i = VpnService.prepare(this)
        if (i != null) vpnPermissionLauncher.launch(i) else startVpnService()
    }
    private fun startVpnService() {
        val pkg = binding.packageInput.text?.toString()?.trim().orEmpty().ifEmpty { getString(R.string.default_target_package) }
        startForegroundService(Intent(this, AluVpnService::class.java).apply {
            action = AluVpnService.ACTION_START; putExtra(AluVpnService.EXTRA_PACKAGE, pkg)
        })
        binding.root.postDelayed({ updateUi() }, 300)
    }
    private fun stopVpnService() {
        startService(Intent(this, AluVpnService::class.java).apply { action = AluVpnService.ACTION_STOP })
        binding.root.postDelayed({ updateUi() }, 300)
    }
    private fun updateUi() {
        val running = AluVpnService.isRunning
        binding.statusText.text = getString(if (running) R.string.status_running else R.string.status_idle)
        binding.toggleBtn.text = getString(if (running) R.string.btn_stop else R.string.btn_start)
        binding.statsText.text = "Flows: ${FlowLogger.flowCount()} | Packets: ${FlowLogger.totalPackets.get()} | Bytes: ${FlowLogger.totalBytes.get()}"
        binding.logText.text = FlowLogger.recentSnapshot()
    }
    override fun onDestroy() { FlowLogger.onUpdate = null; super.onDestroy() }
}
