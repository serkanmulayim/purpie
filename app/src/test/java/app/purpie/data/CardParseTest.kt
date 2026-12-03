package app.purpie.data

import app.purpie.net.IzmirApi
import app.purpie.net.MessageOut
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Test

/** Reading card messages: kinds, option styles, the current value and model groups. */
class CardParseTest {
    /** A card message with this body. */
    private fun card(body: String) = MessageOut("m1", "c1", "agent", "card",
        IzmirApi.json.parseToJsonElement(body) as JsonObject, "sent", 1.0)

    /** A model picker keeps each option's provider group and marks the current model. */
    @Test
    fun modelPickerOptionsKeepGroupAndCurrent() {
        val item = chatItemOf(card("""{"kind":"model","text":"Pick a model:","other":false,"state":"open",
            "answer":"","options":[{"label":"m1","value":"0","style":"","group":"OpenRouter","current":true},
            {"label":"qwen","value":"1","style":"","group":"Local","current":false}]}"""))
        val c = item.card!!
        assertEquals("model", c.kind)
        assertEquals(listOf("OpenRouter" to true, "Local" to false), c.options.map { it.group to it.current })
        assertEquals("Pick a model:", item.text)
    }

    /** Older cards without the new fields read as ungrouped and not current. */
    @Test
    fun approvalCardsWithoutNewFields() {
        val c = chatItemOf(card("""{"kind":"approval","text":"rm?","other":false,"state":"open","answer":"",
            "options":[{"label":"Deny","value":"deny","style":"danger"}]}""")).card!!
        assertEquals(CardOption("Deny", "deny", "danger", current = false, group = ""), c.options.single())
    }
}
