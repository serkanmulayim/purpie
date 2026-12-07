package app.purpie.data

import java.util.Locale

/** One row of the statistics sheet: a plain-language label, the value, and what it means. */
data class StatRow(
    val label: String, // e.g. "Response time"
    val value: String, // e.g. "1.8 s"
    val note: String, // one sentence explaining the number
)

/** Turns a reply's raw metrics into rows a non-expert can read. Rows with no data are left out. */
object MetricsText {
    private const val WORDS_PER_TOKEN = 0.75 // rough English average, used only for the "≈ words" hint

    /** Statistics rows for [m], most useful first. */
    fun rows(m: Metrics): List<StatRow> = buildList {
        m.turnSeconds?.let {
            add(StatRow("Response time", seconds(it),
                "From your message reaching the agent until the whole reply was finished."))
        }
        m.ttftSeconds?.let {
            add(StatRow("First words after", seconds(it), "How long the model took to start writing its answer."))
        }
        val ctx = m.contextLength?.takeIf { it > 0 }
        add(StatRow("Context used",
            if (ctx != null) "${num(m.contextTokens)} of ${num(ctx)} tokens (${pct(m.contextTokens, ctx)})"
            else "${num(m.contextTokens)} tokens",
            "How much of the model's working memory this conversation fills. Near 100%, the agent compresses " +
                "older messages."))
        add(StatRow("Answer length", "${num(m.outputTokens)} tokens (≈ ${num(words(m.outputTokens))} words)",
            "Text the model wrote in this turn. A token is about ¾ of an English word."))
        if (m.reasoningTokens > 0) {
            add(StatRow("Thinking", "${num(m.reasoningTokens)} tokens",
                "Hidden reasoning the model did before answering; it is not shown in the chat."))
        }
        if (m.inputTokens > 0) {
            add(StatRow("New input read", "${num(m.inputTokens)} tokens",
                "Text the model read fresh in this turn: your message, tool results and anything not cached."))
        }
        if (m.cacheReadTokens > 0) {
            add(StatRow("Reused from cache", "${num(m.cacheReadTokens)} tokens",
                "Earlier conversation the provider had already processed; faster and usually cheaper."))
        }
        if (m.apiCalls > 0) {
            add(StatRow("Model calls", m.apiCalls.toString(),
                "Steps the agent took. Each tool it used (search, shell, files) needs another call."))
        }
        if (m.model.isNotBlank()) add(StatRow("Model", m.model, "The model that answered."))
    }

    /** 1234567 → "1,234,567". */
    private fun num(n: Int) = String.format(Locale.US, "%,d", n)

    /** 1.84 → "1.8 s"; under one second keeps two decimals. */
    private fun seconds(s: Double) = String.format(Locale.US, if (s < 1) "%.2f s" else "%.1f s", s)

    /** Share of [part] in [whole] as a whole percent, at least "<1%" when non-zero. */
    private fun pct(part: Int, whole: Int): String {
        val p = part * 100L / whole
        return if (p == 0L && part > 0) "<1%" else "$p%"
    }

    /** Approximate English words for a token count. */
    private fun words(tokens: Int) = (tokens * WORDS_PER_TOKEN).toInt()
}
