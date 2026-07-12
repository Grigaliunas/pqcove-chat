package org.pqcove.chat

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build

class PqcoveApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= 26) getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("connections", "Active connections", NotificationManager.IMPORTANCE_LOW).apply {
                description = "PQCove listeners and encrypted peer sessions"; setShowBadge(false)
            }
        )
    }
}
