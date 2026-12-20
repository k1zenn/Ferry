package dev.ferry.app.protocol

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.util.UUID

object FerryProtocol {
    val MAGIC = byteArrayOf(0x46, 0x52, 0x59, 0x31) // FRY1
    const val KIND_CONTROL: Byte = 0x01
    const val KIND_FILE_CHUNK: Byte = 0x02
    const val MAX_FRAME_SIZE = 16 * 1024 * 1024
    const val WIFI_CHUNK_SIZE = 512 * 1024
    const val MDNS_SERVICE_TYPE = "_ferry._tcp."
    const val DEFAULT_TCP_PORT = 47379
}

data class DecodedFrame(
    val kind: Byte,
    val json: JSONObject? = null,
    val fileId: UUID? = null,
    val offset: Long = 0L,
    val chunkData: ByteArray? = null
)

class FerryFraming(
    rawIn: InputStream,
    rawOut: OutputStream
) {
    private val input = DataInputStream(BufferedInputStream(rawIn, 256 * 1024))
    private val output = DataOutputStream(BufferedOutputStream(rawOut, 256 * 1024))
    var cipher: FerryCrypto.SessionCipher? = null

    fun sendControl(json: JSONObject) {
        val plain = json.toString().toByteArray(Charsets.UTF_8)
        val payload = cipher?.encrypt(plain) ?: plain
        writeRawFrame(FerryProtocol.KIND_CONTROL, payload)
    }

    fun sendFileChunk(fileId: UUID, offset: Long, data: ByteArray, length: Int) {
        val raw = ByteBuffer.allocate(24 + length)
            .putLong(fileId.mostSignificantBits)
            .putLong(fileId.leastSignificantBits)
            .putLong(offset)
            .put(data, 0, length)
            .array()
        val payload = cipher?.encrypt(raw) ?: raw
        writeRawFrame(FerryProtocol.KIND_FILE_CHUNK, payload)
    }

    @Synchronized
    private fun writeRawFrame(kind: Byte, payload: ByteArray) {
        output.write(FerryProtocol.MAGIC)
        output.writeByte(kind.toInt())
        output.writeInt(payload.size)
        output.write(payload)
        output.flush()
    }

    fun recvFrame(): DecodedFrame {
        val magic = ByteArray(4)
        input.readFully(magic)
        require(magic.contentEquals(FerryProtocol.MAGIC)) { "Invalid FRY1 header" }
        val kind = input.readByte()
        val len = input.readInt()
        require(len in 0..FerryProtocol.MAX_FRAME_SIZE) { "Invalid frame size: $len" }
        val raw = ByteArray(len)
        input.readFully(raw)
        val plain = cipher?.decrypt(raw) ?: raw

        return when (kind) {
            FerryProtocol.KIND_CONTROL -> {
                DecodedFrame(kind, json = JSONObject(String(plain, Charsets.UTF_8)))
            }
            FerryProtocol.KIND_FILE_CHUNK -> {
                val bb = ByteBuffer.wrap(plain)
                val msb = bb.long
                val lsb = bb.long
                val offset = bb.long
                val bytes = ByteArray(plain.size - 24)
                bb.get(bytes)
                DecodedFrame(kind, fileId = UUID(msb, lsb), offset = offset, chunkData = bytes)
            }
            else -> error("Unknown packet kind: $kind")
        }
    }

    fun recvControl(): JSONObject {
        val f = recvFrame()
        require(f.kind == FerryProtocol.KIND_CONTROL && f.json != null) { "Expected control frame" }
        return f.json
    }
}

fun jsonStringArray(list: List<String>): JSONArray {
    val arr = JSONArray()
    list.forEach { arr.put(it) }
    return arr
}
