package app.purpie.data

import app.purpie.net.Event
import app.purpie.net.SsmpApi
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The user's voice message: a recording first, then the text the agent heard (the server's message type transcript). */
class VoiceTranscriptTest {
    /** Parse a JSON object literal. */
    private fun obj(text: String) = SsmpApi.json.parseToJsonElement(text) as JsonObject

    /** The voice message as sent: a file marked voice. */
    private fun recording(seq: Long, id: String = "v1", created: Double = 100.0) = Event(seq, "message", obj(
        """{"id":"$id","conversation_id":"c1","sender":"user","type":"file","status":"delivered","created":$created,
            "body":{"file_id":"f-$id","key":"k","name":"voice-$id.ogg","mime":"audio/ogg","size":2048,"caption":"",
            "voice":true}}"""))

    /** The same message once the agent has turned it into text. */
    private fun transcript(seq: Long, id: String = "v1", created: Double = 100.0) = Event(seq, "message", obj(
        """{"id":"$id","conversation_id":"c1","sender":"user","type":"transcript","status":"delivered",
            "created":$created,"body":{"text":"What is the weather?"}}"""))

    /** The transcript replaces the recording in place: same bubble, now the user's text, marked as spoken. */
    @Test
    fun transcriptReplacesTheRecording() {
        val before = ServerChats().apply(listOf(recording(1)))
        assertTrue(before.itemsOf("c1").single().file!!.voice)
        val item = before.apply(listOf(transcript(2))).itemsOf("c1").single()
        assertEquals("v1", item.id)
        assertEquals("text", item.type)
        assertEquals("What is the weather?", item.text)
        assertTrue(item.fromUser && item.spoken)
        assertNull(item.file)
        assertEquals(Delivery.DELIVERED, item.delivery)
        assertEquals(100.0, item.order, 0.0)
    }

    /** A typed message is not marked as spoken. */
    @Test
    fun typedTextIsNotSpoken() {
        val typed = Event(1, "message", obj("""{"id":"t1","conversation_id":"c1","sender":"user","type":"text",
            "status":"sent","created":1.0,"body":{"text":"hi"}}"""))
        assertFalse(ServerChats().apply(listOf(typed)).itemsOf("c1").single().spoken)
    }

    /** Only recordings that are replaced by their text are named for removal from the phone. */
    @Test
    fun replacedRecordingsAreNamedOnce() {
        val chats = ServerChats().apply(listOf(recording(1, "v1"), recording(2, "v2")))
        assertEquals(listOf("f-v1"), chats.replacedRecordings(listOf(transcript(3, "v1"))))
        assertEquals(emptyList<String>(), chats.replacedRecordings(listOf(recording(4, "v2")))) // still a recording
        assertEquals(emptyList<String>(), chats.replacedRecordings(listOf(transcript(5, "unknown"))))
        val after = chats.apply(listOf(transcript(3, "v1")))
        assertEquals(emptyList<String>(), after.replacedRecordings(listOf(transcript(6, "v1")))) // already text
    }

    /** "Converting to text" shows for a minute after the user's own voice message was sent, and only for that. */
    @Test
    fun convertingForOneMinuteAfterSending() {
        val mine = ServerChats().apply(listOf(recording(1, created = 100.0))).itemsOf("c1").single()
        assertEquals(VOICE_CONVERT_MS, mine.convertingLeftMs(100_000))
        assertEquals(20_000L, mine.convertingLeftMs(140_000))
        assertEquals(0L, mine.convertingLeftMs(160_000)) // no text came: a plain recording again
        assertEquals(VOICE_CONVERT_MS, mine.convertingLeftMs(90_000)) // a clock a little behind: never more than a minute
        // Not while it is still being sent, not the agent's voice notes, not other files, not text.
        val sending = ChatItem("s1", "c1", true, "file", "", Double.MAX_VALUE, delivery = Delivery.SENDING,
            file = FileRef("", "", "voice.ogg", "audio/ogg", 1, "", null, true))
        assertEquals(0L, sending.convertingLeftMs(100_000))
        assertEquals(0L, mine.copy(fromUser = false).convertingLeftMs(100_000))
        assertEquals(0L, mine.copy(file = mine.file!!.copy(voice = false)).convertingLeftMs(100_000))
        assertEquals(0L, ChatItem("t1", "c1", true, "text", "hi", 100.0).convertingLeftMs(100_000))
    }
}
