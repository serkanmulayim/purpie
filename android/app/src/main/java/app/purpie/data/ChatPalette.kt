package app.purpie.data

/** Color mode of the app (Settings → Chat colors): dark or light. Colors are defined in ui/Theme.kt. */
enum class ChatPalette(val label: String, val note: String) {
    DARK("Dark", "Dark grey background, deep purple for you, dark green for the agent"),
    LIGHT("Light", "Light background, lighter purple for you, light green for the agent");

    companion object {
        /** The stored choice, or Dark (also for designs that no longer exist). */
        fun of(name: String?): ChatPalette = entries.firstOrNull { it.name == name } ?: DARK
    }
}
