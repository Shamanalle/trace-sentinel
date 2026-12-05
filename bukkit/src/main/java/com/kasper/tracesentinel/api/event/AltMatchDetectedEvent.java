package com.kasper.tracesentinel.api.event;

import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import java.util.Objects;
import java.util.UUID;
import org.bukkit.Bukkit;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;

/**
 * Fired when TraceSentinel detects a high-confidence alt-account correlation between two profiles.
 */
public final class AltMatchDetectedEvent extends Event {

    private static final HandlerList HANDLERS = new HandlerList();

    private final UUID playerUuid;
    private final String playerName;
    private final UUID matchedUuid;
    private final String matchedName;
    private final AltCorrelationEngine.CorrelationResult result;

    public AltMatchDetectedEvent(
            UUID playerUuid,
            String playerName,
            UUID matchedUuid,
            String matchedName,
            AltCorrelationEngine.CorrelationResult result
    ) {
        this(playerUuid, playerName, matchedUuid, matchedName, result, !Bukkit.isPrimaryThread());
    }

    public AltMatchDetectedEvent(
            UUID playerUuid,
            String playerName,
            UUID matchedUuid,
            String matchedName,
            AltCorrelationEngine.CorrelationResult result,
            boolean async
    ) {
        super(async);
        this.playerUuid = Objects.requireNonNull(playerUuid, "playerUuid");
        this.playerName = playerName != null ? playerName : "";
        this.matchedUuid = Objects.requireNonNull(matchedUuid, "matchedUuid");
        this.matchedName = matchedName != null ? matchedName : "";
        this.result = Objects.requireNonNull(result, "result");
    }

    public UUID getPlayerUuid() {
        return playerUuid;
    }

    public String getPlayerName() {
        return playerName;
    }

    public UUID getMatchedUuid() {
        return matchedUuid;
    }

    public String getMatchedName() {
        return matchedName;
    }

    public AltCorrelationEngine.CorrelationResult getResult() {
        return result;
    }

    public int getScore() {
        return result.score();
    }

    public AltCorrelationEngine.ConfidenceTier getTier() {
        return result.tier();
    }

    @Override
    public HandlerList getHandlers() {
        return HANDLERS;
    }

    public static HandlerList getHandlerList() {
        return HANDLERS;
    }
}
