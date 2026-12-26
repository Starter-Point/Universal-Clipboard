package ua.starterpoint.clipboard

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.core.content.FileProvider
import androidx.webkit.WebViewAssetLoader
import android.webkit.WebResourceResponse
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread

/**
 * Universal Clipboard for Android: the server's web UI (encryption, sync, history) in a WebView,
 * plus the native parts a browser can't do — reading shared files from any app, the phone
 * clipboard, saving to Downloads, the Quick Settings tile and self-updates from the user's server.
 */
class MainActivity : Activity() {
    private lateinit var web: WebView
    private val prefs by lazy { getSharedPreferences("ucb", MODE_PRIVATE) }
    private val clipboard by lazy { getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager }

    // incoming "Share": copied into our cache right away (the permission to read it is temporary)
    private class Shared(val id: Int, val name: String, val mime: String, val file: File)
    private val sharedTexts = mutableListOf<String>()
    private val sharedFiles = mutableListOf<Shared>()
    @Volatile private var shareReady = true
    private var sendClipboardOnFocus = false

    private var fileCallback: ValueCallback<Array<Uri>>? = null
    private val outFiles = mutableMapOf<String, File>()

    private val server: String? get() = prefs.getString("server", null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = 0xFF15171B.toInt()
        window.navigationBarColor = 0xFF15171B.toInt()
        web = WebView(this)
        web.setBackgroundColor(0xFF15171B.toInt())
        setContentView(web)
        web.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            mediaPlaybackRequiresUserGesture = true
        }
        web.addJavascriptInterface(Bridge(), "UcbAndroid")
        // The UI is bundled in the APK (assets/web = ../web), not loaded from the server: a compromised
        // server or proxy can't hand the app a script that steals the password or the vault key.
        val assets = WebViewAssetLoader.Builder().addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this)).build()
        web.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, req: WebResourceRequest): WebResourceResponse? =
                assets.shouldInterceptRequest(req.url)
            // only the bundled UI is shown inside the app; every other link opens in the browser
            override fun shouldOverrideUrlLoading(view: WebView, req: WebResourceRequest): Boolean {
                if (req.url.scheme == "https" && req.url.host == WebViewAssetLoader.DEFAULT_DOMAIN) return false
                startActivity(Intent(Intent.ACTION_VIEW, req.url))
                return true
            }
        }
        web.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(view: WebView, cb: ValueCallback<Array<Uri>>, params: FileChooserParams): Boolean {
                fileCallback?.onReceiveValue(null)
                fileCallback = cb
                val i = Intent(Intent.ACTION_GET_CONTENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                    .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                return try { startActivityForResult(i, REQ_FILES); true } catch (e: Exception) { fileCallback = null; false }
            }
        }
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 2)
        ClipSyncService.start(this)
        handleIntent(intent)
        web.loadUrl(APP_URL)
        checkUpdate()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) return
        // Android lets an app read the clipboard only while it has focus
        if (sendClipboardOnFocus) {
            sendClipboardOnFocus = false
            takeClipboardAsShare()
        } else {
            ClipSyncService.start(this, rewatch = true)
            js("window.ucbResumed && ucbResumed()")
        }
    }

    @Deprecated("Activity API")
    override fun onBackPressed() {
        if (web.canGoBack()) web.goBack() else moveTaskToBack(true)
    }

    @Deprecated("Activity API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQ_FILES) return
        val uris = mutableListOf<Uri>()
        if (resultCode == RESULT_OK && data != null) {
            data.clipData?.let { c -> for (i in 0 until c.itemCount) uris.add(c.getItemAt(i).uri) }
            if (uris.isEmpty()) data.data?.let { uris.add(it) }
        }
        fileCallback?.onReceiveValue(uris.toTypedArray())
        fileCallback = null
    }

    private fun js(code: String) = runOnUiThread { web.evaluateJavascript(code, null) }

    // ---------- incoming share / tile ----------

    private fun handleIntent(i: Intent?) {
        when (i?.action) {
            Intent.ACTION_SEND, Intent.ACTION_SEND_MULTIPLE -> {
                val texts = listOfNotNull(i.getStringExtra(Intent.EXTRA_SUBJECT), i.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString())
                    .filter { it.isNotBlank() }.distinct()
                val uris = mutableListOf<Uri>()
                @Suppress("DEPRECATION")
                if (i.action == Intent.ACTION_SEND) (i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM))?.let { uris.add(it) }
                else i.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)?.let { uris.addAll(it) }
                i.clipData?.let { c -> for (n in 0 until c.itemCount) c.getItemAt(n).uri?.let { if (it !in uris) uris.add(it) } }
                // a link shared together with its page title: send only the link
                val link = texts.firstOrNull { it.trim().matches(Regex("^https?://\\S+$")) }
                queueShare(if (uris.isEmpty() && link != null) listOf(link.trim()) else if (uris.isEmpty()) listOf(texts.joinToString("\n")).filter { it.isNotBlank() } else texts, uris)
            }
            ACTION_SEND_CLIPBOARD -> sendClipboardOnFocus = true
        }
    }

    private fun queueShare(texts: List<String>, uris: List<Uri>) {
        if (texts.isEmpty() && uris.isEmpty()) return
        shareReady = false
        thread {
            synchronized(sharedFiles) {
                sharedTexts.addAll(texts)
                val dir = File(cacheDir, "share").apply { mkdirs() }
                for (u in uris) {
                    if (u.scheme != "content") continue
                    try {
                        val name = displayName(u)
                        val f = File(dir, "${System.nanoTime()}")
                        contentResolver.openInputStream(u)!!.use { inp -> FileOutputStream(f).use { inp.copyTo(it) } }
                        sharedFiles.add(Shared(sharedFiles.size + 1000 * sharedTexts.size + (System.nanoTime() % 100000).toInt(), name, contentResolver.getType(u) ?: "application/octet-stream", f))
                    } catch (e: Exception) {
                        js("window.ucbNativeError && ucbNativeError(${JSONObject.quote("Не вдалося прочитати файл: " + e.message)})")
                    }
                }
            }
            shareReady = true
            js("window.ucbShareArrived && ucbShareArrived()")
        }
    }

    private fun displayName(u: Uri): String {
        contentResolver.query(u, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst() && !c.isNull(0)) return c.getString(0)
        }
        return u.lastPathSegment?.substringAfterLast('/') ?: "file"
    }

    /** Tile / shortcut: whatever is on the phone clipboard becomes a share. */
    private fun takeClipboardAsShare() {
        val clip = clipboard.primaryClip
        if (clip == null || clip.itemCount == 0) {
            js("window.ucbNativeError && ucbNativeError('Буфер телефону порожній')")
            return
        }
        if (clip.isSensitive()) {
            js("window.ucbNativeError && ucbNativeError('У буфері пароль — його не надсилаємо')")
            return
        }
        val item = clip.getItemAt(0)
        val uri = item.uri
        if (uri != null) queueShare(emptyList(), listOf(uri))
        else queueShare(listOfNotNull(item.coerceToText(this)?.toString()?.takeIf { it.isNotBlank() }), emptyList())
    }

    // ---------- self-update from the user's server ----------

    private fun checkUpdate(manual: Boolean = false) {
        val s = server ?: return
        thread {
            val v = try { Updater.available(this) } catch (_: Exception) { null }
            if (v == null) { if (manual) js("window.ucbNativeInfo && ucbNativeInfo('Встановлено останню версію')"); return@thread }
            if (prefs.getBoolean("autoUpdate", true)) return@thread downloadUpdate()
            runOnUiThread {
                AlertDialog.Builder(this)
                    .setTitle("Оновлення $v")
                    .setMessage("Доступна нова версія Universal Clipboard. Завантажити й встановити?")
                    .setPositiveButton("Оновити") { _, _ -> downloadUpdate() }
                    .setNegativeButton("Пізніше", null)
                    .show()
            }
        }
    }

    private fun downloadUpdate() {
        js("window.ucbNativeInfo && ucbNativeInfo('Завантаження оновлення…')")
        thread {
            try {
                Updater.install(this) // the app restarts by itself once installed
            } catch (e: Exception) {
                js("window.ucbNativeError && ucbNativeError(${JSONObject.quote("Не вдалося оновити: " + e.message)})")
            }
        }
    }

    // ---------- bridge for the web UI ----------

    inner class Bridge {
        @JavascriptInterface fun version(): String = packageManager.getPackageInfo(packageName, 0).versionName ?: ""

        @JavascriptInterface fun copyText(text: String) = runOnUiThread {
            ClipSyncService.ownWrite(text)
            clipboard.setPrimaryClip(ClipData.newPlainText("Universal Clipboard", text))
        }

        /** The web UI hands its session to the background service (same device, same key). */
        @JavascriptInterface fun setSession(json: String) {
            val j = JSONObject(json)
            if (!j.optBoolean("loggedIn")) {
                prefs.edit().remove("token").remove("key").apply()
                stopService(Intent(this@MainActivity, ClipSyncService::class.java))
                return
            }
            prefs.edit().putString("server", j.getString("server")).putString("token", j.getString("token")).putString("key", j.getString("key"))
                .putString("deviceId", j.optString("deviceId")).putBoolean("autoClip", j.optBoolean("autoClip"))
                .putBoolean("bgSend", j.optBoolean("bgSend", true)).putBoolean("notify", j.optBoolean("notify", true))
                .putBoolean("autoUpdate", j.optBoolean("autoUpdate", true)).apply()
            ClipSyncService.start(this@MainActivity)
        }

        @JavascriptInterface fun bgStatus(): String = JSONObject()
            .put("readLogs", checkSelfPermission(android.Manifest.permission.READ_LOGS) == android.content.pm.PackageManager.PERMISSION_GRANTED)
            .put("overlay", android.provider.Settings.canDrawOverlays(this@MainActivity))
            .put("battery", (getSystemService(POWER_SERVICE) as android.os.PowerManager).isIgnoringBatteryOptimizations(packageName))
            .put("package", packageName)
            .put("watch", ClipSyncService.watch)
            .put("lastTrigger", ClipSyncService.lastTrigger)
            .toString()

        @JavascriptInterface fun openSetting(which: String) = runOnUiThread {
            val i = when (which) {
                "overlay" -> Intent(android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName"))
                "battery" -> Intent(android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName"))
                else -> Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))
            }
            try { startActivity(i) } catch (_: Exception) { startActivity(Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName"))) }
        }

        /** Text on the phone clipboard; "" when empty or not text. Only works while the app is in front. */
        @JavascriptInterface fun readClipboard(): String {
            var out = ""
            val done = CountDownLatch(1)
            runOnUiThread {
                try { out = clipboard.primaryClip?.takeIf { it.itemCount > 0 && !it.isSensitive() }?.getItemAt(0)?.let { if (it.uri != null) "" else it.coerceToText(this@MainActivity)?.toString() } ?: "" }
                catch (_: Exception) {}
                done.countDown()
            }
            done.await()
            return out
        }

        @JavascriptInterface fun pendingShare(): String = synchronized(sharedFiles) {
            JSONObject().put("ready", shareReady)
                .put("texts", JSONArray(sharedTexts))
                .put("files", JSONArray(sharedFiles.map { JSONObject().put("id", it.id).put("name", it.name).put("mime", it.mime).put("size", it.file.length()) }))
                .toString()
        }

        @JavascriptInterface fun readShared(id: Int, offset: Long, len: Int): String {
            val f = synchronized(sharedFiles) { sharedFiles.firstOrNull { it.id == id }?.file } ?: return ""
            RandomAccessFile(f, "r").use { r ->
                r.seek(offset)
                val buf = ByteArray(minOf(len.toLong(), r.length() - offset).coerceAtLeast(0).toInt())
                r.readFully(buf)
                return Base64.encodeToString(buf, Base64.NO_WRAP)
            }
        }

        @JavascriptInterface fun clearShare() = synchronized(sharedFiles) {
            sharedTexts.clear()
            sharedFiles.forEach { it.file.delete() }
            sharedFiles.clear()
        }

        /** Outgoing file in chunks: fileBegin → fileChunk… → fileEnd(action). */
        @JavascriptInterface fun fileBegin(name: String, mime: String): String {
            val token = System.nanoTime().toString()
            val dir = File(cacheDir, "out/$token").apply { mkdirs() }
            val safe = name.substringAfterLast('/').ifBlank { "file" }
            outFiles[token] = File(dir, safe).also { it.writeBytes(ByteArray(0)) }
            outFiles["$token.mime"] = File(mime)
            return token
        }

        @JavascriptInterface fun fileChunk(token: String, b64: String) {
            outFiles[token]?.appendBytes(Base64.decode(b64, Base64.DEFAULT))
        }

        /** action: "download" (to Downloads), "share" (system share sheet), "clipboard" (as an image clip). Returns "" or an error. */
        @JavascriptInterface fun fileEnd(token: String, action: String): String {
            val f = outFiles.remove(token) ?: return "no such file"
            val mime = outFiles.remove("$token.mime")?.path ?: "application/octet-stream"
            return try {
                when (action) {
                    "download" -> {
                        val v = ContentValues().apply {
                            put(MediaStore.Downloads.DISPLAY_NAME, f.name)
                            put(MediaStore.Downloads.MIME_TYPE, mime)
                        }
                        val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v) ?: return "no access to Downloads"
                        contentResolver.openOutputStream(uri)!!.use { out -> f.inputStream().use { it.copyTo(out) } }
                        f.delete()
                    }
                    "share" -> {
                        val uri = FileProvider.getUriForFile(this@MainActivity, AUTHORITY, f)
                        startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
                            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), null))
                    }
                    "clipboard" -> {
                        val uri = FileProvider.getUriForFile(this@MainActivity, AUTHORITY, f)
                        runOnUiThread { clipboard.setPrimaryClip(ClipData.newUri(contentResolver, f.name, uri)) }
                    }
                }
                ""
            } catch (e: Exception) { e.message ?: "error" }
        }

        @JavascriptInterface fun shareText(text: String) {
            startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text), null))
        }

        @JavascriptInterface fun openUrl(url: String) {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }

        @JavascriptInterface fun changeServer() {
            prefs.edit().remove("server").remove("token").remove("key").apply()
            stopService(Intent(this@MainActivity, ClipSyncService::class.java))
        }

        /** Server last used (prefills the setup screen). */
        @JavascriptInterface fun server(): String = prefs.getString("server", null) ?: prefs.getString("lastServer", "") ?: ""

        /** Session saved by versions that loaded the UI from the server (its storage stayed with that origin). */
        @JavascriptInterface fun savedSession(): String {
            val s = Session.load(this@MainActivity) ?: return "{}"
            return JSONObject().put("server", s.server).put("token", s.token).put("deviceId", s.deviceId)
                .put("key", Base64.encodeToString(s.key, Base64.NO_WRAP)).toString()
        }

        @JavascriptInterface fun checkUpdate() = this@MainActivity.checkUpdate(true)
    }

    companion object {
        const val REQ_FILES = 1
        const val APP_URL = "https://" + WebViewAssetLoader.DEFAULT_DOMAIN + "/assets/web/index.html"
        const val AUTHORITY = "ua.starterpoint.clipboard.files"
        const val ACTION_SEND_CLIPBOARD = "ua.starterpoint.clipboard.SEND_CLIPBOARD"
    }
}
