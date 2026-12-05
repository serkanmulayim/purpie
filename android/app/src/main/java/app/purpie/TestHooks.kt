package app.purpie

import android.os.Build

/**
 * Stand-ins for things a UI test cannot use (the camera's QR scanner, another Android version). The end-to-end
 * tests (src/androidTest) set them; they work in debug builds only, a release build ignores them.
 */
object TestHooks {
    @Volatile var scannedCode: String? = null // what "Scan QR code" reads instead of opening the scanner
    @Volatile var sdk: Int? = null // the API level the app acts as (e.g. 36: a phone older than Android 17)
    @Volatile var auth: Boolean? = null // what the app lock's unlock gives instead of showing the system dialog

    /** The text a scan gives without the scanner, or null to use the real scanner. */
    fun scanned(): String? = if (BuildConfig.DEBUG) scannedCode else null

    /** The result of an unlock without the system dialog, or null to show the dialog. */
    fun authResult(): Boolean? = if (BuildConfig.DEBUG) auth else null

    /** This phone's API level, or the one a test set. */
    fun sdkInt(): Int = (if (BuildConfig.DEBUG) sdk else null) ?: Build.VERSION.SDK_INT
}
