package com.kasper.tracesentinel.api.event;

import org.bukkit.Bukkit;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;

/**
 * Fired when TraceSentinel's fail-closed Anti-Raid shield activates or returns to standby.
 */
public final class RaidStateChangeEvent extends Event {

    private static final HandlerList HANDLERS = new HandlerList();

    private final boolean active;
    private final String reason;
    private final long durationMinutes;

    public RaidStateChangeEvent(boolean active, String reason, long durationMinutes) {
        this(active, reason, durationMinutes, !Bukkit.isPrimaryThread());
    }

    public RaidStateChangeEvent(boolean active, String reason, long durationMinutes, boolean async) {
        super(async);
        this.active = active;
        this.reason = reason != null ? reason : "";
        this.durationMinutes = Math.max(0L, durationMinutes);
    }

    public boolean isActive() {
        return active;
    }

    public String getReason() {
        return reason;
    }

    public long getDurationMinutes() {
        return durationMinutes;
    }

    @Override
    public HandlerList getHandlers() {
        return HANDLERS;
    }

    public static HandlerList getHandlerList() {
        return HANDLERS;
    }
}
