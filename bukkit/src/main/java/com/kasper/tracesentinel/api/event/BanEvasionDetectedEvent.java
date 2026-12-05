package com.kasper.tracesentinel.api.event;

import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import java.util.Objects;
import java.util.UUID;
import org.bukkit.Bukkit;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;

/**
 * Fired when a joining account correlates strongly with an actively banned peer account.
 */
public final class BanEvasionDetectedEvent extends Event {

    private static final HandlerList HANDLERS = new HandlerList();

    private final UUID playerUuid;
    private final String playerName;
    private final UUID bannedPeerUuid;
    private final String bannedPeerName;
    private final String banReason;
    private final AltCorrelationEngine.CorrelationResult result;

    public BanEvasionDetectedEvent(
            UUID playerUuid,
            String playerName,
            UUID bannedPeerUuid,
            String bannedPeerName,
            String banReason,
            AltCorrelationEngine.CorrelationResult result
    ) {
        this(playerUuid, playerName, bannedPeerUuid, bannedPeerName, banReason, result, !Bukkit.isPrimaryThread());
    }

    public BanEvasionDetectedEvent(
            UUID playerUuid,
            String playerName,
            UUID bannedPeerUuid,
            String bannedPeerName,
            String banReason,
            AltCorrelationEngine.CorrelationResult result,
            boolean async
    ) {
        super(async);
        this.playerUuid = Objects.requireNonNull(playerUuid, "playerUuid");
        this.playerName = playerName != null ? playerName : "";
        this.bannedPeerUuid = Objects.requireNonNull(bannedPeerUuid, "bannedPeerUuid");
        this.bannedPeerName = bannedPeerName != null ? bannedPeerName : "";
        this.banReason = banReason != null ? banReason : "";
        this.result = Objects.requireNonNull(result, "result");
    }

    public UUID getPlayerUuid() {
        return playerUuid;
    }

    public String getPlayerName() {
        return playerName;
    }

    public UUID getBannedPeerUuid() {
        return bannedPeerUuid;
    }

    public String getBannedPeerName() {
        return bannedPeerName;
    }

    public String getBanReason() {
        return banReason;
    }

    public AltCorrelationEngine.CorrelationResult getResult() {
        return result;
    }

    public int getScore() {
        return result.score();
    }

    @Override
    public HandlerList getHandlers() {
        return HANDLERS;
    }

    public static HandlerList getHandlerList() {
        return HANDLERS;
    }
}
