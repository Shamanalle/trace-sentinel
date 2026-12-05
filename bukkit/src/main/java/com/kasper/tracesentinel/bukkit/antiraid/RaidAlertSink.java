package com.kasper.tracesentinel.bukkit.antiraid;

/**
 * Sink for external anti-raid notifications (e.g. Discord webhooks and forensic audit log).
 */
public interface RaidAlertSink {

    void onRaidStateChanged(boolean active, String reason, long durationMinutes);

    void onRaidBotBlocked(String playerName, String ip, String reason);
}
