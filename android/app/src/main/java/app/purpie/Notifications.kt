package app.purpie

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

/** Notification channels and builders: the background connection, replies, and approvals/questions. */
object Notifications {
    const val CHANNEL_CONNECTION = "connection" // the permanent "connected" notification (Android requires it)
    const val CHANNEL_REPLIES = "replies" // replies from the agent
    const val CHANNEL_CARDS = "cards" // approvals and questions waiting for an answer
    const val ONGOING_ID = 1 // id of the permanent notification
    const val EXTRA_SERVER = "purpie.server" // tap target: server id
    const val EXTRA_PROFILE = "purpie.profile" // tap target: profile id
    const val EXTRA_CONVERSATION = "purpie.conversation" // tap target: conversation id

    /** Create the channels (safe to call often). */
    fun channels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannels(listOf(
            NotificationChannel(CHANNEL_CONNECTION, "Background connection", NotificationManager.IMPORTANCE_MIN).apply {
                description = "Shown while Purpie stays connected to receive notifications" },
            NotificationChannel(CHANNEL_REPLIES, "Replies", NotificationManager.IMPORTANCE_DEFAULT).apply {
                description = "The agent replied" },
            NotificationChannel(CHANNEL_CARDS, "Approvals and questions", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "The agent waits for your answer" },
        ))
    }

    /** The permanent notification of the background connection. */
    fun ongoing(context: Context) = NotificationCompat.Builder(context, CHANNEL_CONNECTION)
        .setSmallIcon(R.drawable.ic_notification)
        .setContentTitle("Connected to the agent")
        .setContentText("Purpie receives replies and approvals in the background.")
        .setContentIntent(open(context, null, null, null))
        .setOngoing(true).setSilent(true)
        .build()

    /** Show (or update) one chat's notification: a reply, or a card when [card] is true. */
    fun post(context: Context, serverId: String, profile: String, conversationId: String, title: String,
             text: String, card: Boolean) {
        val notification = NotificationCompat.Builder(context, if (card) CHANNEL_CARDS else CHANNEL_REPLIES)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(open(context, serverId, profile, conversationId))
            .setAutoCancel(true)
            .setCategory(if (card) NotificationCompat.CATEGORY_REMINDER else NotificationCompat.CATEGORY_MESSAGE)
            .build()
        runCatching { // no permission (Android 13+ asks the user): nothing is shown
            NotificationManagerCompat.from(context).notify("$serverId/$profile/$conversationId".hashCode(), notification)
        }
    }

    /** Remove the chat notifications (the app is open). */
    fun clearChats(context: Context) {
        val manager = NotificationManagerCompat.from(context)
        manager.activeNotifications.filter { it.id != ONGOING_ID }.forEach { manager.cancel(it.tag, it.id) }
    }

    /** Intent that opens the app, at one chat when the ids are given. */
    private fun open(context: Context, serverId: String?, profile: String?, conversationId: String?): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            if (serverId != null) {
                putExtra(EXTRA_SERVER, serverId); putExtra(EXTRA_PROFILE, profile); putExtra(EXTRA_CONVERSATION, conversationId)
            }
        }
        return PendingIntent.getActivity(context, (conversationId ?: "app").hashCode(), intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }
}
