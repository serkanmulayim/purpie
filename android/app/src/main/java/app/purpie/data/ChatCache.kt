package app.purpie.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import app.purpie.net.SsmpApi
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** What the cache holds for one profile: wire forms (still encrypted) and the sync cursor. */
data class CachedProfile(
    val conversations: List<JsonObject>, // wire conversations (title envelopes)
    val messages: List<JsonObject>, // wire messages (body envelopes), oldest first per conversation
    val cursor: Long?, // last sync cursor stored, or null when nothing was cached yet
)

/**
 * Chats kept on the phone exactly as the server sends them: titles and message bodies stay encrypted (envelopes),
 * opened only for display. Ids, times, senders and statuses are plain. Keeps the newest [limit] messages per
 * conversation; older ones are fetched from the server again when needed. App-private storage only.
 */
class ChatCache(context: Context) : SQLiteOpenHelper(context, "chat-cache.db", null, 3) {
    /** Create the tables. */
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE conv (server TEXT NOT NULL, profile TEXT NOT NULL, id TEXT NOT NULL, " +
            "wire TEXT NOT NULL, updated REAL NOT NULL, PRIMARY KEY (server, profile, id))")
        db.execSQL("CREATE TABLE msg (server TEXT NOT NULL, profile TEXT NOT NULL, id TEXT NOT NULL, " +
            "conversation TEXT NOT NULL, wire TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, " +
            "PRIMARY KEY (server, profile, id))")
        db.execSQL("CREATE INDEX msg_by_conversation ON msg (server, profile, conversation, created)")
        db.execSQL("CREATE TABLE cursor (server TEXT NOT NULL, profile TEXT NOT NULL, cursor INTEGER NOT NULL, " +
            "PRIMARY KEY (server, profile))")
        createProfiles(db)
        createSeen(db)
    }

    /** Version 2 added the profile list (so cached chats can be opened offline); version 3 the read markers. */
    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) createProfiles(db)
        if (oldVersion < 3) createSeen(db)
    }

    /** Read markers: per conversation, the agent's messages up to `until` (epoch seconds) are read; the row with
     *  conversation "" is the profile's baseline (everything before its first load on this phone). */
    private fun createSeen(db: SQLiteDatabase) =
        db.execSQL("CREATE TABLE IF NOT EXISTS seen (server TEXT NOT NULL, profile TEXT NOT NULL, " +
            "conversation TEXT NOT NULL, until REAL NOT NULL, PRIMARY KEY (server, profile, conversation))")

    /** One profile's read markers: conversation id ("" = baseline) → read up to (epoch seconds). */
    fun seen(server: String, profile: String): Map<String, Double> = readableDatabase.rawQuery(
        "SELECT conversation, until FROM seen WHERE server = ? AND profile = ?", arrayOf(server, profile))
        .use { c -> buildMap { while (c.moveToNext()) put(c.getString(0), c.getDouble(1)) } }

    /** Mark a conversation ("" = the whole profile's baseline) read up to [until]. */
    fun markSeen(server: String, profile: String, conversation: String, until: Double) = tx { db ->
        db.insertWithOnConflict("seen", null, ContentValues().apply {
            put("server", server); put("profile", profile); put("conversation", conversation); put("until", until)
        }, SQLiteDatabase.CONFLICT_REPLACE)
    }

    /** The table of each server's profiles: id, name and list order. */
    private fun createProfiles(db: SQLiteDatabase) =
        db.execSQL("CREATE TABLE IF NOT EXISTS profile (server TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, " +
            "position INTEGER NOT NULL, PRIMARY KEY (server, id))")

    /** A server's profiles as last seen: (id, name), in the server's order. */
    fun profileList(server: String): List<Pair<String, String>> = readableDatabase.rawQuery(
        "SELECT id, name FROM profile WHERE server = ? ORDER BY position", arrayOf(server))
        .use { c -> buildList { while (c.moveToNext()) add(c.getString(0) to c.getString(1)) } }

    /** Replace a server's profile list. */
    fun saveProfiles(server: String, profiles: List<Pair<String, String>>) = tx { db ->
        db.delete("profile", "server = ?", arrayOf(server))
        profiles.forEachIndexed { i, (id, name) ->
            db.insert("profile", null, ContentValues().apply {
                put("server", server); put("id", id); put("name", name); put("position", i)
            })
        }
    }

    /** Profiles of a server that have anything cached. */
    fun profiles(server: String): List<String> = readableDatabase.rawQuery(
        "SELECT profile FROM cursor WHERE server = ? UNION SELECT profile FROM conv WHERE server = ?",
        arrayOf(server, server)).use { c -> buildList { while (c.moveToNext()) add(c.getString(0)) } }

    /** One profile's cached conversations, messages and cursor. */
    fun load(server: String, profile: String): CachedProfile {
        val db = readableDatabase
        val conversations = db.rawQuery("SELECT wire FROM conv WHERE server = ? AND profile = ?",
            arrayOf(server, profile)).use { c -> buildList { while (c.moveToNext()) add(parse(c.getString(0))) } }
        val messages = db.rawQuery("SELECT wire, status FROM msg WHERE server = ? AND profile = ? " +
            "ORDER BY conversation, created, rowid", arrayOf(server, profile)).use { c ->
            buildList { while (c.moveToNext()) add(JsonObject(parse(c.getString(0)) + ("status" to JsonPrimitive(c.getString(1))))) }
        }
        val cursor = db.rawQuery("SELECT cursor FROM cursor WHERE server = ? AND profile = ?", arrayOf(server, profile))
            .use { c -> if (c.moveToFirst()) c.getLong(0) else null }
        return CachedProfile(conversations, messages, cursor)
    }

    /** Store one raw sync answer's events and its cursor in one transaction, then keep [limit] per conversation. */
    fun saveEvents(server: String, profile: String, events: JsonArray, cursor: Long, limit: Int) = tx { db ->
        val touched = mutableSetOf<String>()
        for (e in events) {
            val o = e.jsonObject
            val data = o["data"] as? JsonObject ?: continue
            when (o["kind"]?.jsonPrimitive?.contentOrNull) {
                "message" -> putMessage(db, server, profile, data)?.let(touched::add)
                "status" -> {
                    val values = ContentValues().apply { put("status", data.str("status")) }
                    db.update("msg", values, "server = ? AND profile = ? AND id = ?",
                        arrayOf(server, profile, data.str("message_id")))
                }
                "conversation" -> putConversation(db, server, profile, data)
                "conversation_deleted" -> deleteConversation(db, server, profile, data.str("id"))
            }
        }
        db.insertWithOnConflict("cursor", null, ContentValues().apply {
            put("server", server); put("profile", profile); put("cursor", cursor)
        }, SQLiteDatabase.CONFLICT_REPLACE)
        touched.forEach { trim(db, server, profile, it, limit) }
    }

    /** Store conversations from a list page. */
    fun saveConversations(server: String, profile: String, conversations: JsonArray) = tx { db ->
        conversations.forEach { putConversation(db, server, profile, it.jsonObject) }
    }

    /** Store messages from a page, then keep [limit] per conversation (older pages beyond it are not kept). */
    fun saveMessages(server: String, profile: String, messages: JsonArray, limit: Int) = tx { db ->
        val touched = messages.mapNotNull { putMessage(db, server, profile, it.jsonObject) }.toSet()
        touched.forEach { trim(db, server, profile, it, limit) }
    }

    /** Remember the sync cursor of a profile. */
    fun saveCursor(server: String, profile: String, cursor: Long) = tx { db ->
        db.insertWithOnConflict("cursor", null, ContentValues().apply {
            put("server", server); put("profile", profile); put("cursor", cursor)
        }, SQLiteDatabase.CONFLICT_REPLACE)
    }

    /** Keep only the newest [limit] messages of every conversation (after the setting changed). */
    fun trimAll(limit: Int) = tx { db ->
        db.rawQuery("SELECT DISTINCT server, profile, conversation FROM msg", null).use { c ->
            buildList { while (c.moveToNext()) add(Triple(c.getString(0), c.getString(1), c.getString(2))) }
        }.forEach { (s, p, conv) -> trim(db, s, p, conv, limit) }
    }

    /** Delete everything cached for one server (forgotten, revoked or paired again). */
    fun deleteServer(server: String) = tx { db ->
        listOf("conv", "msg", "cursor", "profile", "seen").forEach { db.delete(it, "server = ?", arrayOf(server)) }
    }

    /** Delete every cached chat (read markers stay, so unread counts survive the reload). */
    fun clear() = tx { db -> listOf("conv", "msg", "cursor", "profile").forEach { db.delete(it, null, null) } }

    /** Run [block] in one transaction. */
    private fun tx(block: (SQLiteDatabase) -> Unit) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            block(db)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    /** Insert or replace one wire message; returns its conversation id. */
    private fun putMessage(db: SQLiteDatabase, server: String, profile: String, m: JsonObject): String? {
        val conversation = m.str("conversation_id").ifEmpty { return null }
        db.insertWithOnConflict("msg", null, ContentValues().apply {
            put("server", server); put("profile", profile); put("id", m.str("id")); put("conversation", conversation)
            put("wire", m.toString()); put("status", m.str("status").ifEmpty { "sent" })
            put("created", m["created"]?.jsonPrimitive?.doubleOrNull ?: 0.0)
        }, SQLiteDatabase.CONFLICT_REPLACE)
        return conversation
    }

    /** Insert or replace one wire conversation. */
    private fun putConversation(db: SQLiteDatabase, server: String, profile: String, c: JsonObject) {
        db.insertWithOnConflict("conv", null, ContentValues().apply {
            put("server", server); put("profile", profile); put("id", c.str("id")); put("wire", c.toString())
            put("updated", c["updated"]?.jsonPrimitive?.doubleOrNull ?: 0.0)
        }, SQLiteDatabase.CONFLICT_REPLACE)
    }

    /** Delete one conversation and its messages. */
    private fun deleteConversation(db: SQLiteDatabase, server: String, profile: String, id: String) {
        db.delete("conv", "server = ? AND profile = ? AND id = ?", arrayOf(server, profile, id))
        db.delete("msg", "server = ? AND profile = ? AND conversation = ?", arrayOf(server, profile, id))
        db.delete("seen", "server = ? AND profile = ? AND conversation = ?", arrayOf(server, profile, id))
    }

    /** Keep the newest [limit] messages of one conversation. */
    private fun trim(db: SQLiteDatabase, server: String, profile: String, conversation: String, limit: Int) {
        db.execSQL("DELETE FROM msg WHERE server = ? AND profile = ? AND conversation = ? AND rowid NOT IN (" +
            "SELECT rowid FROM msg WHERE server = ? AND profile = ? AND conversation = ? " +
            "ORDER BY created DESC, rowid DESC LIMIT ?)",
            arrayOf<Any>(server, profile, conversation, server, profile, conversation, limit))
    }

    /** JSON text → object. */
    private fun parse(text: String): JsonObject = SsmpApi.json.parseToJsonElement(text).jsonObject

    /** A string field, or "". */
    private fun JsonObject.str(key: String): String = this[key]?.jsonPrimitive?.contentOrNull ?: ""
}
