package ua.starterpoint.clipboard

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.PixelFormat
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.os.Build
import android.os.IBinder
import android.provider.Settings
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Always-on part (foreground service with a permanent notification):
 *  - keeps a WebSocket to the server; new items from other devices show a notification
 *    (and go straight into the phone clipboard when "write new items to the clipboard" is on);
 *  - background sending of what you copy on the phone. Android 10+ forbids background apps to read
 *    the clipboard, so (like KDE Connect) we watch the system log for the clipboard-denied line and
 *    then open an invisible window for a moment to read it. Needs, once: READ_LOGS granted over adb
 *    and "Display over other apps".
 */
class ClipSyncService : Service() {
    private val http = OkHttpClient.Builder().pingInterval(30, TimeUnit.SECONDS).build()
    private var ws: WebSocket? = null
    private var session: Session? = null
    @Volatile private var seq = -1L
    @Volatile private var running = true
    private var backoff = 2000L
    private val devices = mutableMapOf<String, String>()
    private val clipboard by lazy { getSystemService(CLIPBOARD_SERVICE) as ClipboardManager }
    private val nm by lazy { getSystemService(NOTIFICATION_SERVICE) as NotificationManager }
    private var logWatcher: Process? = null
    private var updater: Thread? = null
    private val prefs by lazy { getSharedPreferences("ucb", MODE_PRIVATE) }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        nm.createNotificationChannel(NotificationChannel(CH_SERVICE, "Фонова синхронізація", NotificationManager.IMPORTANCE_MIN))
        nm.createNotificationChannel(NotificationChannel(CH_ITEMS, "Нові елементи", NotificationManager.IMPORTANCE_DEFAULT))
        val n = Notification.Builder(this, CH_SERVICE)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle("Universal Clipboard працює")
            .setContentText("Спільний буфер синхронізується у фоні")
            .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
            .addAction(Notification.Action.Builder(null, "Надіслати буфер",
                PendingIntent.getActivity(this, 1, Intent(this, MainActivity::class.java).setAction(MainActivity.ACTION_SEND_CLIPBOARD), PendingIntent.FLAG_IMMUTABLE)).build())
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) else startForeground(1, n)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val s = Session.load(this)
        if (s == null) { stopSelf(); return START_NOT_STICKY }
        val changed = session?.let { it.token != s.token || it.server != s.server } ?: true
        session = s
        if (changed) { ws?.cancel(); seq = -1; connect() }
        startLogWatcher(intent?.getBooleanExtra("rewatch", false) == true)
        startUpdater()
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        updater?.interrupt()
        ws?.cancel()
        logWatcher?.destroy()
        overlay?.let { try { (getSystemService(WINDOW_SERVICE) as WindowManager).removeView(it) } catch (_: Exception) {} }
        super.onDestroy()
    }

    // ---------- receiving ----------

    private fun connect() {
        val s = session ?: return
        val url = s.server.replaceFirst("http", "ws") + "/api/ws?token=" + s.token
        ws = http.newWebSocket(Request.Builder().url(url).build(), object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) { backoff = 2000 }
            override fun onMessage(webSocket: WebSocket, text: String) {
                val n = JSONObject(text).optLong("seq")
                thread { catchUp(n) }
            }
            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                if (code == 4001) { running = false; stopSelf() }
            }
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = retry()
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = retry()
        })
    }

    private fun retry() {
        if (!running) return
        thread { Thread.sleep(backoff); backoff = minOf(backoff * 2, 60000); if (running) connect() }
    }

    @Synchronized private fun catchUp(serverSeq: Long) {
        val s = session ?: return
        try {
            if (seq < 0) { seq = serverSeq; return } // first contact: only what comes after
            if (serverSeq <= seq) return
            val r = JSONObject(s.api("GET", "/api/items?since=$seq"))
            seq = r.getLong("seq")
            val items = r.getJSONArray("items")
            for (i in 0 until items.length()) {
                val it = items.getJSONObject(i)
                if (it.optBoolean("deleted") || it.optString("device") == s.deviceId) continue
                val m = try { s.decryptMeta(it.getString("meta")) } catch (e: Exception) { continue }
                onIncoming(s, it.optString("device"), m)
            }
        } catch (e: Session.Revoked) {
            running = false; stopSelf()
        } catch (_: Exception) {
        }
    }

    private fun deviceName(s: Session, id: String): String {
        devices[id]?.let { return it }
        try {
            val arr = JSONObject(s.api("GET", "/api/devices")).getJSONArray("devices")
            for (i in 0 until arr.length()) arr.getJSONObject(i).let { devices[it.getString("id")] = it.getString("name") }
        } catch (_: Exception) {}
        return devices[id] ?: "інший пристрій"
    }

    private fun onIncoming(s: Session, device: String, m: JSONObject) {
        val kind = m.optString("kind")
        val text = m.optString("text")
        val preview = when (kind) { "text", "link" -> text.take(200); "image" -> "Зображення"; else -> m.optString("name", "Файл") }
        if (s.autoClip && (kind == "text" || kind == "link")) writeClip(text)
        if (!prefs.getBoolean("notify", true)) return
        val open = PendingIntent.getActivity(this, 2, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val b = Notification.Builder(this, CH_ITEMS)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle("Нове з «${deviceName(s, device)}»")
            .setContentText(preview)
            .setStyle(Notification.BigTextStyle().bigText(preview))
            .setContentIntent(open)
            .setAutoCancel(true)
            // the lock screen shows only that something arrived, not what
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(Notification.Builder(this, CH_ITEMS).setSmallIcon(R.drawable.ic_tile)
                .setContentTitle("Universal Clipboard").setContentText("Нове у спільному буфері").build())
        if ((kind == "text" || kind == "link") && !s.autoClip) {
            val copy = Intent(this, CopyReceiver::class.java).putExtra("text", text)
            b.addAction(Notification.Action.Builder(null, "Копіювати",
                PendingIntent.getBroadcast(this, text.hashCode(), copy, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)).build())
        }
        nm.notify(NOTIFY_ITEM, b.build())
    }

    private fun writeClip(text: String) {
        ownWrite(text)
        clipboard.setPrimaryClip(ClipData.newPlainText("Universal Clipboard", text))
    }

    // ---------- self-update: at start and every 6 h ----------

    private fun startUpdater() {
        if (updater != null) return
        updater = thread(isDaemon = true) {
            while (running) {
                try {
                    if (prefs.getBoolean("autoUpdate", true) && System.currentTimeMillis() - prefs.getLong("updChecked", 0) > 5 * 3600_000L) {
                        prefs.edit().putLong("updChecked", System.currentTimeMillis()).apply()
                        if (Updater.available(this) != null) Updater.install(this)
                    }
                } catch (_: Exception) {}
                try { Thread.sleep(3600_000L) } catch (_: InterruptedException) { break }
            }
        }
    }

    // ---------- sending in the background ----------

    private var listening = false
    private var watchStarted = 0L
    private var overlay: View? = null

    /**
     * rewatch = called while our window is on top. Android 13+ asks "allow access to all device logs?"
     * only for a foreground app and silently gives a background one an empty log, so until the first
     * copy has been caught we restart logcat every time the app is opened.
     */
    private fun startLogWatcher(rewatch: Boolean) {
        val s = session ?: return
        if (!s.bgSend || !canWatch(this)) { watch = if (s.bgSend) "no-permission" else "off"; return }
        showOverlay()
        // (not sooner than a minute: the permission dialog itself takes focus away and back)
        if (logWatcher != null) { if (!rewatch || lastTrigger > 0 || System.currentTimeMillis() - watchStarted < 60_000) return; logWatcher?.destroy(); logWatcher = null }
        // our own listener gets denied on every copy and the system logs it — that's the trigger
        if (!listening) { clipboard.addPrimaryClipChangedListener { }; listening = true }
        val p = try { Runtime.getRuntime().exec(arrayOf("logcat", "-T", "1", "ClipboardService:E", "*:S")) } catch (e: Exception) { watch = "error: ${e.message}"; return }
        logWatcher = p
        watch = "waiting"
        watchStarted = System.currentTimeMillis()
        thread {
            try {
                p.inputStream.bufferedReader().forEachLine { line ->
                    if (line.contains(packageName) && line.contains("Denying clipboard access")) {
                        lastTrigger = System.currentTimeMillis()
                        watch = "working"
                        if (lastTrigger > ownWriteUntil) {
                            startActivity(Intent(this, ClipReadActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION))
                        }
                    }
                }
            } catch (_: Exception) {
            } finally { if (logWatcher === p) { logWatcher = null; watch = "stopped" } }
        }
    }

    /** Android 15 lets "display over other apps" start activities from the background only while one of its windows is shown: a 1-px, untouchable one. */
    private fun showOverlay() {
        if (overlay != null || !Settings.canDrawOverlays(this)) return
        val v = View(this).apply { setBackgroundColor(0x01000000) }
        val lp = WindowManager.LayoutParams(1, 1, WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE, PixelFormat.TRANSLUCENT)
            .apply { gravity = Gravity.TOP or Gravity.START }
        try { (getSystemService(WINDOW_SERVICE) as WindowManager).addView(v, lp); overlay = v } catch (_: Exception) {}
    }

    companion object {
        const val CH_SERVICE = "service"
        const val CH_ITEMS = "items"
        const val NOTIFY_ITEM = 2
        @Volatile var ownWriteUntil = 0L
        @Volatile var watch = "off"
        @Volatile var lastTrigger = 0L
        @Volatile var lastOwnText: String? = null

        fun ownWrite(text: String) { lastOwnText = text; ownWriteUntil = System.currentTimeMillis() + 1500 }

        fun canWatch(ctx: Context) =
            ctx.checkSelfPermission(android.Manifest.permission.READ_LOGS) == PackageManager.PERMISSION_GRANTED && Settings.canDrawOverlays(ctx)

        fun start(ctx: Context, rewatch: Boolean = false) {
            if (Session.load(ctx) == null) return
            try { ctx.startForegroundService(Intent(ctx, ClipSyncService::class.java).putExtra("rewatch", rewatch)) } catch (_: Exception) {}
        }
    }
}

/** "Копіювати" button on a notification. */
class CopyReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        val text = intent.getStringExtra("text") ?: return
        ClipSyncService.ownWrite(text)
        (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("Universal Clipboard", text))
        (ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).cancel(ClipSyncService.NOTIFY_ITEM)
    }
}

/** Starts the service after a reboot / app update. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        (ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).cancel(Updater.NOTIFY)
        ClipSyncService.start(ctx)
    }
}
