package net.arkfile.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.IBinder

class TransferService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_CANCEL) {
            (application as ArkfileApplication).model?.let { model ->
                model.requestStop()
                model.cancelQueuedTransfer()
            }
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_UPDATE) {
            lastText = intent.getStringExtra(EXTRA_TEXT)?.ifBlank { lastText } ?: lastText
        }
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, "Transfers", NotificationManager.IMPORTANCE_LOW),
        )
        startForeground(NOTICE, notification())
        return START_NOT_STICKY
    }

    private fun notification(): Notification {
        val cancel = PendingIntent.getService(
            this,
            0,
            Intent(this, TransferService::class.java).setAction(ACTION_CANCEL),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("Arkfile")
            .setContentText(lastText)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(
                Notification.Action.Builder(
                    android.graphics.drawable.Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
                    "Cancel",
                    cancel,
                ).build(),
            )
            .build()
    }

    companion object {
        const val CHANNEL = "arkfile-transfers"
        const val NOTICE = 41
        const val ACTION_CANCEL = "net.arkfile.app.TRANSFER_CANCEL"
        const val ACTION_UPDATE = "net.arkfile.app.TRANSFER_UPDATE"
        const val EXTRA_TEXT = "text"
        @Volatile
        var lastText: String = "A file transfer is running"
    }
}
