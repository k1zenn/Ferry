package dev.ferry.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import dev.ferry.app.databinding.ActivityShareReceiverBinding
import dev.ferry.app.net.FerryClient
import kotlinx.coroutines.launch

class ShareReceiverActivity : AppCompatActivity() {
    private lateinit var binding: ActivityShareReceiverBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityShareReceiverBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.btnShareClose.setOnClickListener { finish() }

        val client = FerryClient.get(this)
        lifecycleScope.launch {
            if (!client.isConnected()) {
                binding.tvShareStatus.text = "Connecting to Windows PC..."
                val ok = client.connectToLastPairedIfAvailable()
                if (!ok) {
                    binding.tvShareStatus.text = "PC unreachable on current Wi-Fi.\nOpen Ferry to scan Wi-Fi Direct QR."
                    return@launch
                }
            }

            when (intent?.action) {
                Intent.ACTION_SEND -> {
                    val text = intent.getStringExtra(Intent.EXTRA_TEXT)
                    val streamUri = getParcelableUri(intent, Intent.EXTRA_STREAM)
                    if (streamUri != null) {
                        binding.tvShareStatus.text = "Streaming file to PC..."
                        runCatching {
                            client.sendUri(streamUri) { pct ->
                                runOnUiThread { binding.shareProgress.progress = pct }
                            }
                        }.onSuccess {
                            finish()
                        }.onFailure {
                            binding.tvShareStatus.text = "Failed: ${it.message}"
                        }
                    } else if (!text.isNullOrBlank()) {
                        binding.tvShareStatus.text = "Sending text/link..."
                        runCatching { client.sendText(text) }
                            .onSuccess { finish() }
                            .onFailure { binding.tvShareStatus.text = "Failed: ${it.message}" }
                    } else {
                        finish()
                    }
                }
                Intent.ACTION_SEND_MULTIPLE -> {
                    val uris = getParcelableUriList(intent)
                    if (uris.isEmpty()) {
                        finish()
                        return@launch
                    }
                    for ((idx, uri) in uris.withIndex()) {
                        binding.tvShareStatus.text = "Sending ${idx + 1} of ${uris.size}..."
                        runCatching {
                            client.sendUri(uri) { pct ->
                                runOnUiThread { binding.shareProgress.progress = pct }
                            }
                        }.onFailure {
                            binding.tvShareStatus.text = "Failed on item ${idx + 1}: ${it.message}"
                            return@launch
                        }
                    }
                    finish()
                }
                else -> finish()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun getParcelableUri(intent: Intent, key: String): Uri? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(key, Uri::class.java)
        } else {
            intent.getParcelableExtra(key)
        }

    @Suppress("DEPRECATION")
    private fun getParcelableUriList(intent: Intent): ArrayList<Uri> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java) ?: arrayListOf()
        } else {
            intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM) ?: arrayListOf()
        }
}
