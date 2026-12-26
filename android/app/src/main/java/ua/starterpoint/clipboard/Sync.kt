package ua.starterpoint.clipboard

import android.content.Context
import android.util.Base64
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Password managers mark what they copy as sensitive (Android 13+); such clips never leave the phone. */
fun android.content.ClipData.isSensitive() =
    description?.extras?.getBoolean("android.content.extra.IS_SENSITIVE") == true

/**
 * The same protocol and encryption as web/app.js, for the background service:
 * AES-256-GCM metadata with AAD "meta", content hash = HMAC(HMAC(key, "ucb-hash"), "text\0" + text).
 * The session (server, token, vault key) is handed over by the web UI via the JS bridge.
 */
class Session(val server: String, val token: String, val key: ByteArray, val deviceId: String, val autoClip: Boolean, val bgSend: Boolean) {
    companion object {
        fun load(ctx: Context): Session? {
            val p = ctx.getSharedPreferences("ucb", Context.MODE_PRIVATE)
            val server = p.getString("server", null) ?: return null
            val token = p.getString("token", null) ?: return null
            val key = p.getString("key", null) ?: return null
            return Session(server, token, Base64.decode(key, Base64.DEFAULT), p.getString("deviceId", "") ?: "",
                p.getBoolean("autoClip", false), p.getBoolean("bgSend", true))
        }
    }

    private fun hmac(k: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(k, "HmacSHA256")); doFinal(data) }
    private val hashKey by lazy { hmac(key, "ucb-hash".toByteArray()) }

    fun decryptMeta(b64: String): JSONObject {
        val d = Base64.decode(b64, Base64.DEFAULT)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, d, 0, 12))
        c.updateAAD("meta".toByteArray())
        return JSONObject(String(c.doFinal(d, 12, d.size - 12)))
    }

    private fun encryptMeta(json: String): String {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        c.updateAAD("meta".toByteArray())
        return Base64.encodeToString(iv + c.doFinal(json.toByteArray()), Base64.NO_WRAP)
    }

    fun api(method: String, path: String, body: String? = null): String {
        val c = URL(server + path).openConnection() as HttpURLConnection
        c.requestMethod = method
        c.connectTimeout = 15000; c.readTimeout = 30000
        c.setRequestProperty("Authorization", "Bearer $token")
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/json")
            c.outputStream.use { it.write(body.toByteArray()) }
        }
        if (c.responseCode == 401) throw Revoked()
        if (c.responseCode >= 300) throw RuntimeException("HTTP ${c.responseCode}")
        return c.inputStream.bufferedReader().readText()
    }

    /** Encrypts and uploads text, exactly like addText() in the web UI. */
    fun sendText(text: String) {
        if (text.isBlank() || text.toByteArray().size > 1 shl 20) return
        val hash = hmac(hashKey, ("text\u0000" + text).toByteArray()).joinToString("") { "%02x".format(it) }
        val t = text.trim()
        val kind = if (t.length < 4096 && Regex("^(https?://|www\\.)\\S+$", RegexOption.IGNORE_CASE).matches(t)) "link" else "text"
        val meta = encryptMeta(JSONObject().put("kind", kind).put("text", text).toString())
        api("POST", "/api/items", JSONObject().put("hash", hash).put("meta", meta).put("chunks", 0).put("size", 0).toString())
    }

    class Revoked : Exception("device revoked")
}
