package app.purpie.data

/** When a sync loop tries again after a failed request, and whether the failure is shown. */
object SyncRetry {
    /** Wait before the one quick retry right after a loop started (the app just came to the foreground). */
    const val QUICK_MS = 300L

    /** Waits after the first, second, third and every later failure in a row. */
    private val WAITS_MS = listOf(2_000L, 5_000L, 10_000L, 30_000L)

    /**
     * Whether a failure is retried quickly without being shown: only the first request since the loop started
     * ([fresh]), and only when the Hermes did not answer ([answered] = it answered with an error, which is shown).
     * Right after the app comes back, the network may not be ready or an old connection may be dead.
     */
    fun quiet(fresh: Boolean, answered: Boolean): Boolean = fresh && !answered

    /** Wait in ms after [failures] shown failures in a row (1 = the first). */
    fun waitMs(failures: Int): Long = WAITS_MS[minOf(maxOf(failures, 1) - 1, WAITS_MS.size - 1)]
}
