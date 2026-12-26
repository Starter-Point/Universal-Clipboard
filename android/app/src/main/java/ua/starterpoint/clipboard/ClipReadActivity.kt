package ua.starterpoint.clipboard

import android.app.Activity
import android.content.ClipboardManager
import android.os.Bundle
import kotlin.concurrent.thread

/**
 * Invisible, focus-taking window: Android only lets the focused app read the clipboard.
 * It reads the text, hands it to the uploader and closes right away.
 */
class ClipReadActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setDimAmount(0f)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) return
        val cb = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
        val text = try {
            cb.primaryClip?.takeIf { it.itemCount > 0 && !it.isSensitive() }?.getItemAt(0)?.takeIf { it.uri == null }?.coerceToText(this)?.toString()
        } catch (_: Exception) { null }
        finish()
        overridePendingTransition(0, 0)
        if (text.isNullOrBlank() || text == ClipSyncService.lastOwnText || text == lastSent) return
        lastSent = text
        val s = Session.load(this) ?: return
        thread { try { s.sendText(text) } catch (_: Exception) { lastSent = null } }
    }

    companion object { @Volatile var lastSent: String? = null }
}
