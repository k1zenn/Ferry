package dev.ferry.app.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.os.Build
import java.util.UUID

data class PairedPc(
    val deviceId: String,
    val deviceName: String,
    val masterKeyB64: String,
    val lastHost: String,
    val lastPort: Int
)

data class FeedMessage(
    val id: String,
    val peerName: String,
    val isOutgoing: Boolean,
    val kind: String,
    val text: String?,
    val url: String?,
    val fileName: String?,
    val fileSize: Long?,
    val localUri: String?,
    val transport: String,
    val status: String,
    val createdAtMs: Long
)

class FerryStore(context: Context) : SQLiteOpenHelper(context, "ferry_android.db", null, 1) {
    private val prefs = context.getSharedPreferences("ferry_prefs", Context.MODE_PRIVATE)

    fun deviceId(): String {
        val existing = prefs.getString("device_id", null)
        if (existing != null) return existing
        val created = UUID.randomUUID().toString()
        prefs.edit().putString("device_id", created).apply()
        return created
    }

    fun deviceName(): String = Build.MODEL ?: "Android Phone"

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE paired_pcs (
                device_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                master_key_b64 TEXT NOT NULL,
                last_host TEXT NOT NULL,
                last_port INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE feed_items (
                id TEXT PRIMARY KEY,
                peer_name TEXT NOT NULL,
                is_outgoing INTEGER NOT NULL,
                kind TEXT NOT NULL,
                text TEXT,
                url TEXT,
                file_name TEXT,
                file_size INTEGER,
                local_uri TEXT,
                transport TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {}

    fun savePairedPc(pc: PairedPc) {
        val cv = ContentValues().apply {
            put("device_id", pc.deviceId)
            put("device_name", pc.deviceName)
            put("master_key_b64", pc.masterKeyB64)
            put("last_host", pc.lastHost)
            put("last_port", pc.lastPort)
        }
        writableDatabase.insertWithOnConflict("paired_pcs", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getPairedPc(deviceId: String): PairedPc? {
        readableDatabase.rawQuery(
            "SELECT device_id, device_name, master_key_b64, last_host, last_port FROM paired_pcs WHERE device_id = ?",
            arrayOf(deviceId)
        ).use { c ->
            if (c.moveToFirst()) {
                return PairedPc(c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getInt(4))
            }
        }
        return null
    }

    fun listPairedPcs(): List<PairedPc> {
        val out = mutableListOf<PairedPc>()
        readableDatabase.rawQuery(
            "SELECT device_id, device_name, master_key_b64, last_host, last_port FROM paired_pcs",
            null
        ).use { c ->
            while (c.moveToNext()) {
                out.add(PairedPc(c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getInt(4)))
            }
        }
        return out
    }

    fun upsertFeed(msg: FeedMessage) {
        val cv = ContentValues().apply {
            put("id", msg.id)
            put("peer_name", msg.peerName)
            put("is_outgoing", if (msg.isOutgoing) 1 else 0)
            put("kind", msg.kind)
            put("text", msg.text)
            put("url", msg.url)
            put("file_name", msg.fileName)
            put("file_size", msg.fileSize)
            put("local_uri", msg.localUri)
            put("transport", msg.transport)
            put("status", msg.status)
            put("created_at_ms", msg.createdAtMs)
        }
        writableDatabase.insertWithOnConflict("feed_items", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun listFeed(limit: Int = 150): List<FeedMessage> {
        val out = mutableListOf<FeedMessage>()
        readableDatabase.rawQuery(
            """
            SELECT id, peer_name, is_outgoing, kind, text, url, file_name, file_size, local_uri, transport, status, created_at_ms
            FROM feed_items ORDER BY created_at_ms DESC LIMIT ?
            """.trimIndent(),
            arrayOf(limit.toString())
        ).use { c ->
            while (c.moveToNext()) {
                out.add(
                    FeedMessage(
                        id = c.getString(0),
                        peerName = c.getString(1),
                        isOutgoing = c.getInt(2) != 0,
                        kind = c.getString(3),
                        text = c.getString(4),
                        url = c.getString(5),
                        fileName = c.getString(6),
                        fileSize = if (c.isNull(7)) null else c.getLong(7),
                        localUri = c.getString(8),
                        transport = c.getString(9),
                        status = c.getString(10),
                        createdAtMs = c.getLong(11)
                    )
                )
            }
        }
        return out.reversed()
    }
}
