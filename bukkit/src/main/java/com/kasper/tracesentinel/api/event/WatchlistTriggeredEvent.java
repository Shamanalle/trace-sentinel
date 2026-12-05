package com.kasper.tracesentinel.api.event;

import java.util.Objects;
import java.util.UUID;
import org.bukkit.Bukkit;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;

/**
 * Fired when a player matches an active forensic watchlist rule ({@code ALERT}, {@code MUTE}, or {@code KICK}).
 */
public final class WatchlistTriggeredEvent extends Event {

    private static final HandlerList HANDLERS = new HandlerList();

    private final UUID playerUuid;
    private final String playerName;
    private final String ip;
    private final String ruleKey;
    private final String action;
    private final String reason;

    public WatchlistTriggeredEvent(
            UUID playerUuid,
            String playerName,
            String ip,
            String ruleKey,
            String action,
            String reason
    ) {
        this(playerUuid, playerName, ip, ruleKey, action, reason, !Bukkit.isPrimaryThread());
    }

    public WatchlistTriggeredEvent(
            UUID playerUuid,
            String playerName,
            String ip,
            String ruleKey,
            String action,
            String reason,
            boolean async
    ) {
        super(async);
        this.playerUuid = Objects.requireNonNull(playerUuid, "playerUuid");
        this.playerName = playerName != null ? playerName : "";
        this.ip = ip != null ? ip : "";
        this.ruleKey = ruleKey != null ? ruleKey : "";
        this.action = action != null ? action : "";
        this.reason = reason != null ? reason : "";
    }

    public UUID getPlayerUuid() {
        return playerUuid;
    }

    public String getPlayerName() {
        return playerName;
    }

    public String getIp() {
        return ip;
    }

    public String getRuleKey() {
        return ruleKey;
    }

    public String getAction() {
        return action;
    }

    public String getReason() {
        return reason;
    }

    @Override
    public HandlerList getHandlers() {
        return HANDLERS;
    }

    public static HandlerList getHandlerList() {
        return HANDLERS;
    }
}
