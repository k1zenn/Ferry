package dev.ferry.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import dev.ferry.app.data.FeedMessage
import dev.ferry.app.databinding.ActivityMainBinding
import dev.ferry.app.databinding.ItemFeedMessageBinding
import dev.ferry.app.net.FerryClient
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private lateinit var client: FerryClient
    private val adapter = FeedAdapter()

    private val filePicker = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isEmpty()) return@registerForActivityResult
        lifecycleScope.launch {
            for (u in uris) {
                runCatching { client.sendUri(u) }
                    .onFailure { toast("Send failed: ${it.message}") }
            }
        }
    }

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val raw = result.contents ?: return@registerForActivityResult
        handleQrPayload(raw)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        client = FerryClient.get(this)
        client.startDiscovery()

        binding.rvFeed.layoutManager = LinearLayoutManager(this).apply { stackFromEnd = true }
        binding.rvFeed.adapter = adapter
        refreshFeed()

        lifecycleScope.launch {
            client.connectToLastPairedIfAvailable()
        }

        lifecycleScope.launch {
            client.connectionState.collect { st ->
                binding.tvStatus.text = st
            }
        }

        lifecycleScope.launch {
            client.feedUpdated.collect {
                refreshFeed()
            }
        }

        lifecycleScope.launch {
            client.transferProgress.collect { prog ->
                if (prog == null) {
                    binding.progressBanner.visibility = View.GONE
                } else {
                    binding.progressBanner.visibility = View.VISIBLE
                    binding.tvProgress.text = "${prog.first}: ${prog.second}%"
                    binding.progressBar.progress = prog.second
                }
            }
        }

        binding.btnSend.setOnClickListener {
            val txt = binding.etMessage.text.toString().trim()
            if (txt.isEmpty()) return@setOnClickListener
            binding.etMessage.setText("")
            lifecycleScope.launch {
                runCatching { client.sendText(txt) }
                    .onFailure { toast("Not connected: ${it.message}") }
            }
        }

        binding.btnAttach.setOnClickListener {
            filePicker.launch(arrayOf("*/*"))
        }

        binding.btnScanQr.setOnClickListener {
            val opts = ScanOptions()
                .setPrompt("Scan Ferry QR on Windows PC")
                .setBeepEnabled(false)
                .setOrientationLocked(true)
            qrLauncher.launch(opts)
        }

        binding.btnPairManual.setOnClickListener {
            showManualConnectDialog()
        }
    }

    private fun handleQrPayload(raw: String) {
        if (raw.startsWith("WIFI:", ignoreCase = true)) {
            val ssid = Regex("(?:^|;)S:([^;]+)").find(raw)?.groupValues?.getOrNull(1).orEmpty()
            val pass = Regex("(?:^|;)P:([^;]+)").find(raw)?.groupValues?.getOrNull(1).orEmpty()
            if (ssid.isNotEmpty()) {
                lifecycleScope.launch {
                    runCatching {
                        client.joinWifiDirectAndConnect(ssid, pass, "192.168.137.1", 47379, null)
                    }.onFailure { toast("Wi-Fi Direct join failed: ${it.message}") }
                }
                return
            }
        }
        runCatching {
            val obj = JSONObject(raw)
            val pin = obj.optString("pin")
            val tcpPort = obj.optInt("tcp_port", 47379)
            val wfd = obj.optJSONObject("wifi_direct")
            lifecycleScope.launch {
                if (wfd != null) {
                    val ssid = wfd.getString("ssid")
                    val pass = wfd.getString("passphrase")
                    val hostIp = wfd.getString("host_ip")
                    val port = wfd.optInt("port", tcpPort)
                    runCatching {
                        client.joinWifiDirectAndConnect(ssid, pass, hostIp, port, pin)
                    }.onFailure { toast("Wi-Fi Direct connect failed: ${it.message}") }
                } else {
                    val addrs = obj.getJSONArray("addrs")
                    for (i in 0 until addrs.length()) {
                        val ip = addrs.getString(i)
                        val res = runCatching { client.pairWithPc(ip, tcpPort, pin) }
                        if (res.isSuccess) return@launch
                    }
                    toast("Could not reach PC on LAN. Turn on Wi-Fi Direct on PC.")
                }
            }
        }.onFailure {
            toast("Unrecognized QR code")
        }
    }

    private fun showManualConnectDialog() {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 8)
        }
        val etHost = EditText(this).apply { hint = "PC IP (e.g. 192.168.1.42)" }
        val etPin = EditText(this).apply { hint = "6-digit PIN (blank if already paired)" }
        box.addView(etHost)
        box.addView(etPin)

        AlertDialog.Builder(this)
            .setTitle("Connect to Windows PC")
            .setView(box)
            .setPositiveButton("Connect") { _, _ ->
                val host = etHost.text.toString().trim()
                val pin = etPin.text.toString().trim()
                if (host.isEmpty()) return@setPositiveButton
                lifecycleScope.launch {
                    runCatching {
                        if (pin.isEmpty()) client.connectAuthenticated(host, 47379)
                        else client.pairWithPc(host, 47379, pin)
                    }.onFailure { toast("Failed: ${it.message}") }
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun refreshFeed() {
        val list = client.store.listFeed()
        adapter.submit(list)
        if (list.isNotEmpty()) {
            binding.rvFeed.scrollToPosition(list.size - 1)
        }
    }

    private fun toast(msg: String) {
        runOnUiThread { Toast.makeText(this, msg, Toast.LENGTH_SHORT).show() }
    }

    inner class FeedAdapter : RecyclerView.Adapter<FeedAdapter.VH>() {
        private var items = listOf<FeedMessage>()
        private val fmt = SimpleDateFormat("HH:mm", Locale.getDefault())

        fun submit(newItems: List<FeedMessage>) {
            items = newItems
            notifyDataSetChanged()
        }

        inner class VH(val b: ItemFeedMessageBinding) : RecyclerView.ViewHolder(b.root)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemFeedMessageBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            val b = holder.b
            val params = b.bubbleContainer.layoutParams as FrameLayout.LayoutParams
            params.gravity = if (item.isOutgoing) Gravity.END else Gravity.START
            b.bubbleContainer.layoutParams = params
            b.bubbleContainer.setBackgroundResource(
                if (item.isOutgoing) R.drawable.bg_bubble_out else R.drawable.bg_bubble_in
            )

            b.tvContent.text = when {
                item.fileName != null -> "${item.fileName} (${fmtBytes(item.fileSize ?: 0)})"
                item.url != null -> item.url
                else -> item.text.orEmpty()
            }
            b.tvMeta.text = "${if (item.isOutgoing) "You" else item.peerName} • ${fmt.format(Date(item.createdAtMs))} • ${item.transport}"

            if (item.localUri != null && item.fileName != null && !item.isOutgoing) {
                b.actionsRow.visibility = View.VISIBLE
                b.btnAction.text = "Open"
                b.btnAction.setOnClickListener {
                    runCatching {
                        val intent = Intent(Intent.ACTION_VIEW).apply {
                            setDataAndType(Uri.parse(item.localUri), "*/*")
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        startActivity(intent)
                    }
                }
            } else if (item.text != null || item.url != null) {
                b.actionsRow.visibility = View.VISIBLE
                b.btnAction.text = "Copy"
                b.btnAction.setOnClickListener {
                    val cm = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("Ferry", item.url ?: item.text))
                    toast("Copied")
                }
            } else {
                b.actionsRow.visibility = View.GONE
            }
        }
    }

    private fun fmtBytes(n: Long): String {
        val units = arrayOf("B", "KB", "MB", "GB")
        var v = n.toDouble()
        var idx = 0
        while (v >= 1024 && idx < units.size - 1) {
            v /= 1024.0
            idx++
        }
        return if (idx == 0) "$n B" else String.format(Locale.US, "%.1f %s", v, units[idx])
    }
}
