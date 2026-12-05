package com.kasper.tracesentinel.bukkit.hook.punishment;

import java.util.UUID;

/**
 * Disabled punishment backend returning no active bans or historical IPs.
 */
public final class NoOpPunishmentHook implements PunishmentHook {

    @Override
    public BanStatus query(UUID uuid, String name, String currentIp) {
        return BanStatus.NONE;
    }

    @Override
    public String providerName() {
        return "None";
    }
}
