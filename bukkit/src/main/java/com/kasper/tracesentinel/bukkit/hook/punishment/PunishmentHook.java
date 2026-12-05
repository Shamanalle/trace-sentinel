package com.kasper.tracesentinel.bukkit.hook.punishment;

import java.util.Set;
import java.util.UUID;

/**
 * Pluggable soft-depend adapter querying active bans and historical IP records for ban-evasion detection.
 */
public interface PunishmentHook {

    /**
     * Immutable punishment snapshot returned by a punishment backend.
     */
    record BanStatus(boolean activeBan, String reason, Set<String> historyIps) {
        public static final BanStatus NONE = new BanStatus(false, "", Set.of());

        public BanStatus {
            reason = reason == null ? "" : reason.trim();
            historyIps = historyIps == null ? Set.of() : Set.copyOf(historyIps);
        }
    }

    /**
     * Queries active ban status and optional IP history off the main server thread.
     */
    BanStatus query(UUID uuid, String name, String currentIp);

    /**
     * Human-readable provider identifier (e.g. {@code LiteBans}, {@code LibertyBans}, {@code Vanilla}).
     */
    String providerName();
}
