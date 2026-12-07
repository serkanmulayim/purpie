package app.purpie.data

import android.content.Context
import java.io.File

/** How long downloaded files stay on the phone (they are downloaded again when needed). */
enum class KeepFiles(val label: String, val days: Int?) {
    WEEK("1 week", 7), MONTH("1 month", 30), FOREVER("Forever", null);

    companion object {
        /** The stored choice, or the default. */
        fun of(name: String?): KeepFiles = entries.firstOrNull { it.name == name } ?: WEEK
    }
}

/**
 * Downloaded files, kept in app-private storage exactly as the server sends them (encrypted), one folder per server.
 * A plain copy exists only briefly, in a private temporary folder, while another app opens or receives it.
 * Old files go after the "keep files" time, and the oldest when the total passes [MAX_BYTES].
 */
class FileStore(context: Context) {
    private val root = File(context.filesDir, "file-cache") // encrypted files: <server>/<file id>
    private val temp = File(context.cacheDir, "shared") // plain copies handed to other apps (see file_paths.xml)

    companion object {
        const val MAX_BYTES = 500L * 1024 * 1024 // total size of kept files
        private const val DAY_MS = 24L * 60 * 60 * 1000 // one day
    }

    /** The encrypted copy of a file, or null if it is not on the phone. Marks it as just used. */
    fun cached(serverId: String, fileId: String): ByteArray? {
        val f = File(File(root, safe(serverId)), safe(fileId))
        if (!f.isFile) return null
        f.setLastModified(System.currentTimeMillis())
        return f.readBytes()
    }

    /** Remove the phone's copy of one file, if there is one. */
    fun delete(serverId: String, fileId: String) {
        File(File(root, safe(serverId)), safe(fileId)).delete()
    }

    /** Keep a downloaded (still encrypted) file. */
    fun keep(serverId: String, fileId: String, blob: ByteArray) {
        val dir = File(root, safe(serverId)).apply { mkdirs() }
        val f = File(dir, safe(fileId))
        val part = File(dir, safe(fileId) + ".part")
        part.writeBytes(blob)
        part.renameTo(f)
    }

    /** A private, temporary plain copy for another app (opening or sharing); earlier ones are removed first. */
    fun plainCopy(name: String, bytes: ByteArray): File {
        clearTemp()
        val dir = File(temp, System.nanoTime().toString()).apply { mkdirs() }
        return File(dir, safeName(name)).apply { writeBytes(bytes) }
    }

    /** Remove the temporary plain copies. */
    fun clearTemp() {
        temp.deleteRecursively()
    }

    /** Remove files older than the keep time, then the oldest until the total fits [MAX_BYTES]. */
    fun prune(keep: KeepFiles) {
        val files = root.walkTopDown().filter { it.isFile }.toMutableList()
        keep.days?.let { days ->
            val cutoff = System.currentTimeMillis() - days * DAY_MS
            files.filter { it.lastModified() < cutoff }.forEach { it.delete(); files.remove(it) }
        }
        var total = files.sumOf { it.length() }
        for (f in files.sortedBy { it.lastModified() }) {
            if (total <= MAX_BYTES) break
            total -= f.length()
            f.delete()
        }
    }

    /** Total size of kept files, in bytes. */
    fun size(): Long = root.walkTopDown().filter { it.isFile }.sumOf { it.length() }

    /** Remove one server's files. */
    fun deleteServer(serverId: String) {
        File(root, safe(serverId)).deleteRecursively()
        clearTemp()
    }

    /** Remove every kept file. */
    fun clear() {
        root.deleteRecursively()
        clearTemp()
    }

    /** An id as a file name (ids are [A-Za-z0-9_-], but never trust them as paths). */
    private fun safe(id: String): String = id.filter { it.isLetterOrDigit() || it == '-' || it == '_' }.ifEmpty { "_" }

    /** A display name as a file name: no folders or control characters. */
    private fun safeName(name: String): String =
        name.substringAfterLast('/').substringAfterLast('\\').filter { it.code >= 32 && it !in "<>:\"|?*" }
            .take(120).ifBlank { "file" }
}
