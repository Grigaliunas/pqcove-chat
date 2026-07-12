package org.pqcove.chat.service

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.IBinder
import androidx.core.app.NotificationCompat
import org.pqcove.chat.MainActivity

class PqcoveConnectionService : Service() {
    companion object { const val ACTION_STOP = "org.pqcove.chat.STOP"; const val EXTRA_DESCRIPTION = "description" }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stopSelf(); return START_NOT_STICKY }
        startForeground(7443, notification(intent?.getStringExtra(EXTRA_DESCRIPTION) ?: "Listener active"))
        return START_NOT_STICKY
    }
    private fun notification(description: String): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this, 1, Intent(this, javaClass).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, "connections").setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle("PQCove active").setContentText(description).setOngoing(true).setContentIntent(open)
            .addAction(0, "Stop", stop).setVisibility(NotificationCompat.VISIBILITY_PRIVATE).build()
    }
    override fun onBind(intent: Intent?): IBinder? = null
}
