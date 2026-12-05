package com.kasper.tracesentinel.bukkit.hook.auth;

import java.util.UUID;
import java.util.function.Consumer;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

/**
 * Disabled authentication backend; preserves fail-closed semantics during active raids.
 */
public final class NoOpAuthHook implements AuthHook {

    @Override
    public boolean isRegistered(String playerName, UUID uuid, boolean failClosed) {
        return !failClosed;
    }

    @Override
    public AccountInfo queryAccount(String name, UUID uuid) {
        return AccountInfo.UNREGISTERED;
    }

    @Override
    public void registerRegistrationListener(Plugin plugin, Consumer<Player> onRegistered) {
    }

    @Override
    public String providerName() {
        return "None";
    }
}
