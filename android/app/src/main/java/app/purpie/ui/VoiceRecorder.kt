package app.purpie.ui

import android.content.Context
import android.media.MediaRecorder
import java.io.File

/** Records one voice message at a time from the microphone, as Ogg Opus (small, and read by the agent's speech-to-text). */
class VoiceRecorder(private val context: Context) {
    private var recorder: MediaRecorder? = null // the recording in progress, if any
    private var file: File? = null // where it is written (app cache, deleted after reading)
    private var startedAt = 0L // when it started (ms, monotonic)

    /** Start recording; false if the microphone could not be opened. */
    fun start(): Boolean {
        cancel()
        val out = File(context.cacheDir, "voice-recording.ogg")
        val r = MediaRecorder(context)
        return try {
            r.setAudioSource(MediaRecorder.AudioSource.MIC)
            r.setOutputFormat(MediaRecorder.OutputFormat.OGG)
            r.setAudioEncoder(MediaRecorder.AudioEncoder.OPUS)
            r.setAudioChannels(1)
            r.setAudioSamplingRate(48_000)
            r.setAudioEncodingBitRate(32_000)
            r.setOutputFile(out.path)
            r.prepare()
            r.start()
            recorder = r
            file = out
            startedAt = android.os.SystemClock.elapsedRealtime()
            true
        } catch (e: Exception) {
            r.release()
            out.delete()
            false
        }
    }

    /** Milliseconds recorded so far (0 when not recording). */
    fun elapsedMs(): Long = if (recorder == null) 0 else android.os.SystemClock.elapsedRealtime() - startedAt

    /** Stop and return the recording's bytes, or null when it was shorter than [minMs] or failed. */
    fun finish(minMs: Long = 700): ByteArray? {
        val r = recorder ?: return null
        val out = file
        val long = elapsedMs() >= minMs
        recorder = null
        file = null
        val ok = runCatching { r.stop() }.isSuccess // stop() throws when nothing was recorded
        r.release()
        val bytes = if (ok && long) out?.readBytes() else null
        out?.delete()
        return bytes
    }

    /** Stop and throw the recording away. */
    fun cancel() {
        recorder?.let { r -> runCatching { r.stop() }; r.release() }
        recorder = null
        file?.delete()
        file = null
    }
}
