package ua.starterpoint.clipboard

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Self-update from the user's own server (/download/android.json + the APK), installed through
 * PackageInstaller. On Android 12+ an app may update itself without a prompt once it is the
 * "installer of record" — i.e. after the first update done this way (the very first one asks).
 */
object Updater {
    const val NOTIFY = 3

    /** versionName of a newer build on the server, or null. */
    fun available(ctx: Context): String? {
        val server = ctx.getSharedPreferences("ucb", Context.MODE_PRIVATE).getString("server", null) ?: return null
        val c = URL("$server/download/android.json?t=${System.currentTimeMillis()}").openConnection() as HttpURLConnection
        c.connectTimeout = 8000; c.readTimeout = 8000
        if (c.responseCode != 200) return null
        val j = JSONObject(c.inputStream.bufferedReader().readText())
        val current = ctx.packageManager.getPackageInfo(ctx.packageName, 0).longVersionCode
        return if (j.getLong("versionCode") > current) j.optString("versionName") else null
    }

    /** Downloads and installs; blocking, call off the main thread. */
    fun install(ctx: Context) {
        val server = ctx.getSharedPreferences("ucb", Context.MODE_PRIVATE).getString("server", null) ?: return
        val pi = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(ctx.packageName)
            if (Build.VERSION.SDK_INT >= 31) setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            if (Build.VERSION.SDK_INT >= 34) setRequestUpdateOwnership(true)
        }
        val id = pi.createSession(params)
        pi.openSession(id).use { s ->
            // the query gets past CDN caches (Cloudflare keeps .apk for hours)
            val c = URL("$server/download/universal-clipboard-android.apk?t=${System.currentTimeMillis()}").openConnection() as HttpURLConnection
            c.connectTimeout = 15000; c.readTimeout = 60000
            c.inputStream.use { inp -> s.openWrite("app.apk", 0, -1).use { out -> inp.copyTo(out); s.fsync(out) } }
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
            s.commit(PendingIntent.getBroadcast(ctx, id, Intent(ctx, UpdateReceiver::class.java), flags).intentSender)
        }
    }
}

/** Result of an install session: asks the user when Android requires it (first update), otherwise nothing to do. */
class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -99) != PackageInstaller.STATUS_PENDING_USER_ACTION) return
        @Suppress("DEPRECATION")
        val confirm = (intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try { ctx.startActivity(confirm) } catch (_: Exception) {}
        // in case Android didn't let us open it from the background
        val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(Updater.NOTIFY, Notification.Builder(ctx, ClipSyncService.CH_ITEMS)
            .setSmallIcon(R.drawable.ic_tile)
            .setContentTitle("Оновлення Universal Clipboard готове")
            .setContentText("Натисніть, щоб встановити")
            .setContentIntent(PendingIntent.getActivity(ctx, 9, confirm, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            .setAutoCancel(true)
            .build())
    }
}
