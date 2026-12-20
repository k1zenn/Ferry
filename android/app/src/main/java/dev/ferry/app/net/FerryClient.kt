package dev.ferry.app.net

import android.content.ContentValues
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiNetworkSpecifier
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import dev.ferry.app.data.FeedMessage
import dev.ferry.app.data.FerryStore
import dev.ferry.app.data.PairedPc
import dev.ferry.app.protocol.FerryCrypto
import dev.ferry.app.protocol.FerryFraming
import dev.ferry.app.protocol.FerryProtocol
import dev.ferry.app.protocol.jsonStringArray
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.net.SocketFactory

class FerryClient private constructor(private val appContext: Context) {

    companion object {
        @Volatile
        private var INSTANCE: FerryClient? = null

        fun get(context: Context): FerryClient =
            INSTANCE ?: synchronized(this) {
                INSTANCE ?: FerryClient(context.applicationContext).also { INSTANCE = it }
            }
    }

    val store = FerryStore(appContext)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val connectionState = MutableStateFlow("Disconnected")
    val feedUpdated = MutableSharedFlow<Unit>(extraBufferCapacity = 16)
    val transferProgress = MutableStateFlow<Pair<String, Int>?>(null)

    @Volatile
    private var activeSocket: Socket? = null

    @Volatile
    private var activeFraming: FerryFraming? = null

    @Volatile
    private var activePeerName: String = "Windows PC"

    @Volatile
    private var activeTransport: String = "lan"

    @Volatile
    private var boundWifiDirectNetwork: Network? = null

    private val pendingAccepts = ConcurrentHashMap<String, CompletableDeferred<Long>>()
    private val pendingAcks = ConcurrentHashMap<String, CompletableDeferred<Result<Unit>>>()

    private var nsdManager: NsdManager? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null

    fun isConnected(): Boolean = activeFraming != null && activeSocket?.isClosed == false

    fun startDiscovery() {
        if (discoveryListener != null) return
        val mgr = appContext.getSystemService(Context.NSD_SERVICE) as? NsdManager ?: return
        nsdManager = mgr

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                discoveryListener = null
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                discoveryListener = null
            }
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                mgr.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(si: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        val attrs = resolved.attributes
                        val devId = attrs["device_id"]?.toString(Charsets.UTF_8) ?: return
                        val host = resolved.host?.hostAddress ?: return
                        val port = resolved.port
                        if (!isConnected() && store.getPairedPc(devId) != null) {
                            scope.launch {
                                runCatching { connectAuthenticated(host, port, "lan") }
                            }
                        }
                    }
                })
            }
        }
        discoveryListener = listener
        runCatching {
            mgr.discoverServices(FerryProtocol.MDNS_SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        }
    }

    suspend fun connectToLastPairedIfAvailable(): Boolean {
        if (isConnected()) return true
        for (pc in store.listPairedPcs()) {
            val ok = runCatching {
                connectAuthenticated(pc.lastHost, pc.lastPort, "lan")
            }.isSuccess
            if (ok) return true
        }
        return false
    }

    suspend fun joinWifiDirectAndConnect(
        ssid: String,
        passphrase: String,
        hostIp: String,
        port: Int,
        pin: String?
    ) = withContext(Dispatchers.IO) {
        connectionState.value = "Joining Wi-Fi Direct ($ssid)..."
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val spec = WifiNetworkSpecifier.Builder()
            .setSsid(ssid)
            .setWpa2Passphrase(passphrase)
            .build()
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .setNetworkSpecifier(spec)
            .build()

        val deferredNet = CompletableDeferred<Network>()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                deferredNet.complete(network)
            }
            override fun onUnavailable() {
                deferredNet.completeExceptionally(IllegalStateException("Wi-Fi Direct unavailable"))
            }
        }
        cm.requestNetwork(req, cb)
        val network = withTimeout(25_000) { deferredNet.await() }
        boundWifiDirectNetwork = network

        if (!pin.isNullOrBlank()) {
            pairWithPc(hostIp, port, pin, "wifi_direct", network.socketFactory)
        } else {
            connectAuthenticated(hostIp, port, "wifi_direct", network.socketFactory)
        }
    }

    suspend fun pairWithPc(
        host: String,
        port: Int,
        pin: String,
        transport: String = "lan",
        socketFactory: SocketFactory = SocketFactory.getDefault()
    ) = withContext(Dispatchers.IO) {
        closeSession()
        connectionState.value = "Pairing with $host..."
        val socket = socketFactory.createSocket()
        socket.tcpNoDelay = true
        socket.connect(InetSocketAddress(host, port), 5000)

        val framing = FerryFraming(socket.getInputStream(), socket.getOutputStream())
        val clientKp = FerryCrypto.EphemeralKeyPair()
        val clientNonce = FerryCrypto.randomBytes(16)

        framing.sendControl(JSONObject().apply {
            put("type", "pair_request")
            put("device_id", store.deviceId())
            put("device_name", store.deviceName())
            put("platform", "android")
            put("eph_pubkey_b64", clientKp.publicB64())
            put("nonce_b64", FerryCrypto.b64Encode(clientNonce))
        })

        val challenge = framing.recvControl()
        require(challenge.getString("type") == "pair_challenge") { "Unexpected response: $challenge" }
        val serverId = challenge.getString("device_id")
        val serverName = challenge.getString("device_name")
        val serverEph = FerryCrypto.b64Decode(challenge.getString("eph_pubkey_b64"))
        val serverNonce = FerryCrypto.b64Decode(challenge.getString("nonce_b64"))
        val salt = FerryCrypto.b64Decode(challenge.getString("salt_b64"))

        val pinKey = FerryCrypto.derivePinKey(pin, salt)
        val ecdhSecret = clientKp.diffieHellman(serverEph)

        val clientTag = FerryCrypto.computePairTag(
            pinKey, "ferry-pair-client-v1", clientKp.publicSec1, serverEph, clientNonce, serverNonce
        )
        framing.sendControl(JSONObject().apply {
            put("type", "pair_verify")
            put("auth_tag_b64", FerryCrypto.b64Encode(clientTag))
        })

        val confirm = framing.recvControl()
        require(confirm.getString("type") == "pair_confirm" && confirm.getBoolean("ok")) {
            confirm.optString("error", "Pairing rejected")
        }
        val serverTag = FerryCrypto.b64Decode(confirm.getString("auth_tag_b64"))
        val expectedServerTag = FerryCrypto.computePairTag(
            pinKey, "ferry-pair-server-v1", clientKp.publicSec1, serverEph, clientNonce, serverNonce
        )
        require(FerryCrypto.verifyTagEq(serverTag, expectedServerTag)) { "Server tag mismatch" }

        val masterKey = FerryCrypto.deriveMasterKey(ecdhSecret, pinKey, clientNonce, serverNonce)
        store.savePairedPc(
            PairedPc(serverId, serverName, FerryCrypto.b64Encode(masterKey), host, port)
        )

        framing.cipher = FerryCrypto.SessionCipher(ecdhSecret, masterKey, clientNonce, serverNonce)
        startSessionLoop(socket, framing, serverName, transport)
    }

    suspend fun connectAuthenticated(
        host: String,
        port: Int,
        transport: String = "lan",
        socketFactory: SocketFactory = SocketFactory.getDefault()
    ) = withContext(Dispatchers.IO) {
        closeSession()
        val socket = socketFactory.createSocket()
        socket.tcpNoDelay = true
        socket.connect(InetSocketAddress(host, port), 3000)

        val framing = FerryFraming(socket.getInputStream(), socket.getOutputStream())
        val clientKp = FerryCrypto.EphemeralKeyPair()
        val clientNonce = FerryCrypto.randomBytes(16)

        framing.sendControl(JSONObject().apply {
            put("type", "hello")
            put("device_id", store.deviceId())
            put("device_name", store.deviceName())
            put("platform", "android")
            put("eph_pubkey_b64", clientKp.publicB64())
            put("nonce_b64", FerryCrypto.b64Encode(clientNonce))
            put("lan_addrs", jsonStringArray(emptyList()))
            put("tcp_port", 0)
        })

        val ack = framing.recvControl()
        val msgType = ack.getString("type")
        if (msgType == "auth_reject") {
            socket.close()
            error(ack.optString("reason", "Rejected"))
        }
        require(msgType == "hello_ack") { "Unexpected handshake response: $ack" }

        val serverId = ack.getString("device_id")
        val serverName = ack.getString("device_name")
        val pc = store.getPairedPc(serverId) ?: run {
            socket.close()
            error("Not paired with $serverName")
        }
        val masterKey = FerryCrypto.b64Decode(pc.masterKeyB64)
        val serverEph = FerryCrypto.b64Decode(ack.getString("eph_pubkey_b64"))
        val serverNonce = FerryCrypto.b64Decode(ack.getString("nonce_b64"))
        val serverTag = FerryCrypto.b64Decode(ack.getString("auth_tag_b64"))

        val expectedServerTag = FerryCrypto.computeSessionAuthTag(
            masterKey, "ferry-auth-server-v1", clientKp.publicSec1, serverEph, clientNonce, serverNonce
        )
        require(FerryCrypto.verifyTagEq(serverTag, expectedServerTag)) {
            socket.close()
            "Server auth tag mismatch"
        }

        val clientTag = FerryCrypto.computeSessionAuthTag(
            masterKey, "ferry-auth-client-v1", clientKp.publicSec1, serverEph, clientNonce, serverNonce
        )
        framing.sendControl(JSONObject().apply {
            put("type", "auth_confirm")
            put("auth_tag_b64", FerryCrypto.b64Encode(clientTag))
        })

        val ecdhSecret = clientKp.diffieHellman(serverEph)
        store.savePairedPc(pc.copy(deviceName = serverName, lastHost = host, lastPort = port))

        framing.cipher = FerryCrypto.SessionCipher(ecdhSecret, masterKey, clientNonce, serverNonce)
        startSessionLoop(socket, framing, serverName, transport)
    }

    private fun startSessionLoop(
        socket: Socket,
        framing: FerryFraming,
        peerName: String,
        transport: String
    ) {
        activeSocket = socket
        activeFraming = framing
        activePeerName = peerName
        activeTransport = transport
        connectionState.value = "Connected • $peerName (${if (transport == "wifi_direct") "Wi-Fi Direct" else "LAN"})"

        scope.launch {
            val incomingFiles = mutableMapOf<UUID, IncomingFile>()
            try {
                while (!socket.isClosed) {
                    val frame = framing.recvFrame()
                    if (frame.kind == FerryProtocol.KIND_CONTROL && frame.json != null) {
                        handleControl(frame.json, framing, peerName, transport, incomingFiles)
                    } else if (frame.kind == FerryProtocol.KIND_FILE_CHUNK && frame.fileId != null && frame.chunkData != null) {
                        val st = incomingFiles[frame.fileId] ?: continue
                        st.out.write(frame.chunkData)
                        st.sha.update(frame.chunkData)
                        st.written += frame.chunkData.size
                        val pct = ((st.written * 100) / st.size.coerceAtLeast(1)).toInt()
                        transferProgress.value = st.name to pct
                    }
                }
            } catch (_: Throwable) {
            } finally {
                incomingFiles.values.forEach { runCatching { it.out.close() } }
                transferProgress.value = null
                if (activeSocket === socket) {
                    closeSession()
                }
            }
        }
    }

    private data class IncomingFile(
        val itemId: String,
        val name: String,
        val size: Long,
        val out: OutputStream,
        val uri: Uri?,
        val sha: MessageDigest,
        var written: Long = 0L
    )

    private fun handleControl(
        msg: JSONObject,
        framing: FerryFraming,
        peerName: String,
        transport: String,
        incomingFiles: MutableMap<UUID, IncomingFile>
    ) {
        when (msg.optString("type")) {
            "chat_item" -> {
                val itemId = msg.getString("item_id")
                val kind = msg.getString("kind")
                val text = if (msg.isNull("text")) null else msg.optString("text")
                val url = if (msg.isNull("url")) null else msg.optString("url")
                store.upsertFeed(
                    FeedMessage(
                        id = itemId,
                        peerName = peerName,
                        isOutgoing = false,
                        kind = kind,
                        text = text,
                        url = url,
                        fileName = null,
                        fileSize = null,
                        localUri = null,
                        transport = transport,
                        status = "completed",
                        createdAtMs = msg.optLong("created_at_ms", System.currentTimeMillis())
                    )
                )
                framing.sendControl(JSONObject().put("type", "chat_ack").put("item_id", itemId))
                feedUpdated.tryEmit(Unit)
            }
            "file_offer" -> {
                val itemId = msg.getString("item_id")
                val fileIdStr = msg.getString("file_id")
                val fileId = UUID.fromString(fileIdStr)
                val fileName = msg.getString("file_name")
                val fileSize = msg.getLong("file_size")
                val mime = msg.optString("mime_type", "application/octet-stream")

                val (uri, outStream) = createDownloadsOutput(fileName, mime)
                incomingFiles[fileId] = IncomingFile(
                    itemId = itemId,
                    name = fileName,
                    size = fileSize,
                    out = BufferedOutputStream(outStream, 256 * 1024),
                    uri = uri,
                    sha = MessageDigest.getInstance("SHA-256")
                )
                framing.sendControl(
                    JSONObject().put("type", "file_accept").put("file_id", fileIdStr).put("resume_offset", 0L)
                )
            }
            "file_complete" -> {
                val fileIdStr = msg.getString("file_id")
                val fileId = UUID.fromString(fileIdStr)
                val expectedSha = msg.optString("sha256_hex", "")
                val st = incomingFiles.remove(fileId) ?: return
                st.out.flush()
                st.out.close()
                transferProgress.value = null

                val actualSha = st.sha.digest().joinToString("") { "%02x".format(it) }
                val ok = expectedSha.isEmpty() || expectedSha.equals(actualSha, ignoreCase = true)

                store.upsertFeed(
                    FeedMessage(
                        id = st.itemId,
                        peerName = peerName,
                        isOutgoing = false,
                        kind = "file",
                        text = null,
                        url = null,
                        fileName = st.name,
                        fileSize = st.size,
                        localUri = st.uri?.toString(),
                        transport = transport,
                        status = if (ok) "completed" else "failed",
                        createdAtMs = System.currentTimeMillis()
                    )
                )
                framing.sendControl(
                    JSONObject()
                        .put("type", "file_ack")
                        .put("file_id", fileIdStr)
                        .put("ok", ok)
                )
                feedUpdated.tryEmit(Unit)
            }
            "file_accept" -> {
                val fileId = msg.getString("file_id")
                pendingAccepts.remove(fileId)?.complete(msg.optLong("resume_offset", 0L))
            }
            "file_ack" -> {
                val fileId = msg.getString("file_id")
                val ok = msg.optBoolean("ok", false)
                val deferred = pendingAcks.remove(fileId)
                if (ok) deferred?.complete(Result.success(Unit))
                else deferred?.complete(Result.failure(IllegalStateException(msg.optString("error", "Rejected"))))
            }
            "ping" -> {
                framing.sendControl(JSONObject().put("type", "pong").put("ts_ms", msg.optLong("ts_ms")))
            }
        }
    }

    suspend fun sendText(text: String) = withContext(Dispatchers.IO) {
        val trimmed = text.trim()
        require(trimmed.isNotEmpty())
        val framing = activeFraming ?: error("Not connected to Windows PC")

        val isLink = (trimmed.startsWith("http://") || trimmed.startsWith("https://")) &&
            !trimmed.any { it.isWhitespace() }
        val kind = if (isLink) "link" else "text"
        val itemId = UUID.randomUUID().toString()
        val now = System.currentTimeMillis()

        framing.sendControl(JSONObject().apply {
            put("type", "chat_item")
            put("item_id", itemId)
            put("sender_id", store.deviceId())
            put("sender_name", store.deviceName())
            put("kind", kind)
            put("text", trimmed)
            if (isLink) put("url", trimmed) else put("url", JSONObject.NULL)
            put("created_at_ms", now)
        })

        store.upsertFeed(
            FeedMessage(
                id = itemId,
                peerName = activePeerName,
                isOutgoing = true,
                kind = kind,
                text = trimmed,
                url = if (isLink) trimmed else null,
                fileName = null,
                fileSize = null,
                localUri = null,
                transport = activeTransport,
                status = "completed",
                createdAtMs = now
            )
        )
        feedUpdated.tryEmit(Unit)
    }

    suspend fun sendUri(uri: Uri, onProgress: ((Int) -> Unit)? = null) = withContext(Dispatchers.IO) {
        val framing = activeFraming ?: error("Not connected to Windows PC")
        val cr = appContext.contentResolver
        val (fileName, fileSize) = queryUriMeta(uri)
        val mime = cr.getType(uri) ?: "application/octet-stream"

        // Streaming SHA-256 without buffering the file in RAM
        val shaHex = cr.openInputStream(uri)?.use { stream ->
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(FerryProtocol.WIFI_CHUNK_SIZE)
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
            md.digest().joinToString("") { "%02x".format(it) }
        } ?: error("Cannot read file")

        val itemId = UUID.randomUUID().toString()
        val fileUuid = UUID.randomUUID()
        val fileId = fileUuid.toString()
        val now = System.currentTimeMillis()

        val acceptDef = CompletableDeferred<Long>()
        val ackDef = CompletableDeferred<Result<Unit>>()
        pendingAccepts[fileId] = acceptDef
        pendingAcks[fileId] = ackDef

        framing.sendControl(JSONObject().apply {
            put("type", "file_offer")
            put("item_id", itemId)
            put("file_id", fileId)
            put("file_name", fileName)
            put("file_size", fileSize)
            put("mime_type", mime)
            put("sha256_hex", shaHex)
            put("created_at_ms", now)
        })

        withTimeout(15_000) { acceptDef.await() }

        var sentBytes = 0L
        cr.openInputStream(uri)?.use { stream ->
            val buf = ByteArray(FerryProtocol.WIFI_CHUNK_SIZE)
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                framing.sendFileChunk(fileUuid, sentBytes, buf, n)
                sentBytes += n
                val pct = ((sentBytes * 100) / fileSize.coerceAtLeast(1)).toInt()
                transferProgress.value = fileName to pct
                onProgress?.invoke(pct)
            }
        }
        transferProgress.value = null

        framing.sendControl(JSONObject().apply {
            put("type", "file_complete")
            put("file_id", fileId)
            put("sha256_hex", shaHex)
        })

        withTimeout(30_000) { ackDef.await() }.getOrThrow()

        store.upsertFeed(
            FeedMessage(
                id = itemId,
                peerName = activePeerName,
                isOutgoing = true,
                kind = if (mime.startsWith("image/")) "image" else "file",
                text = null,
                url = null,
                fileName = fileName,
                fileSize = sentBytes,
                localUri = uri.toString(),
                transport = activeTransport,
                status = "completed",
                createdAtMs = now
            )
        )
        feedUpdated.tryEmit(Unit)
    }

    private fun queryUriMeta(uri: Uri): Pair<String, Long> {
        var name = "file.bin"
        var size = 0L
        appContext.contentResolver.query(uri, null, null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val nIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sIdx = c.getColumnIndex(OpenableColumns.SIZE)
                if (nIdx >= 0) name = c.getString(nIdx) ?: name
                if (sIdx >= 0) size = c.getLong(sIdx)
            }
        }
        return name to size
    }

    private fun createDownloadsOutput(fileName: String, mime: String): Pair<Uri?, OutputStream> {
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, fileName)
            put(MediaStore.Downloads.MIME_TYPE, mime)
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Ferry")
        }
        val cr = appContext.contentResolver
        val uri = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: error("Failed to allocate Downloads/Ferry file")
        val out = cr.openOutputStream(uri) ?: error("Failed to open output stream")
        return uri to out
    }

    fun closeSession() {
        runCatching { activeSocket?.close() }
        activeSocket = null
        activeFraming = null
        connectionState.value = "Disconnected"
    }
}
