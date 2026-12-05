package com.kasper.tracesentinel.bukkit.hook.auth;

import java.util.UUID;
import java.util.function.Consumer;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.HandlerList;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.plugin.Plugin;

/**
 * Built-in authentication backend for online-mode Paper/Purpur and Velocity servers.
 * Uses local Bukkit player data ({@code hasPlayedBefore()} / {@code getFirstPlayed()}) without blocking Mojang HTTP calls.
 */
public final class OnlineModeAuthAdapter implements AuthHook {

    private volatile Listener joinListener;

    @Override
    public boolean isRegistered(String playerName, UUID uuid, boolean failClosed) {
        try {
            OfflinePlayer off = resolveOfflinePlayer(playerName, uuid);
            if (off == null) {
                return false;
            }
            return off.hasPlayedBefore() || off.getFirstPlayed() > 0L;
        } catch (Throwable ex) {
            return !failClosed;
        }
    }

    @Override
    public AccountInfo queryAccount(String name, UUID uuid) {
        try {
            OfflinePlayer off = resolveOfflinePlayer(name, uuid);
            if (off == null) {
                return AccountInfo.UNREGISTERED;
            }
            long firstPlayed = off.getFirstPlayed();
            boolean played = off.hasPlayedBefore() || firstPlayed > 0L;
            return new AccountInfo(played, Math.max(0L, firstPlayed), "", "", "");
        } catch (Throwable ex) {
            return AccountInfo.UNREGISTERED;
        }
    }

    @Override
    public void registerRegistrationListener(Plugin plugin, Consumer<Player> onRegistered) {
        shutdown();
        if (plugin == null || onRegistered == null) {
            return;
        }
        Listener listener = new Listener() {
            @EventHandler(priority = EventPriority.LOWEST)
            public void onFirstJoin(PlayerJoinEvent event) {
                Player player = event.getPlayer();
                if (!player.hasPlayedBefore()) {
                    onRegistered.accept(player);
                }
            }
        };
        Bukkit.getPluginManager().registerEvents(listener, plugin);
        this.joinListener = listener;
    }

    @Override
    public void shutdown() {
        Listener listener = this.joinListener;
        this.joinListener = null;
        if (listener != null) {
            HandlerList.unregisterAll(listener);
        }
    }

    private static OfflinePlayer resolveOfflinePlayer(String name, UUID uuid) {
        if (uuid != null) {
            return Bukkit.getOfflinePlayer(uuid);
        }
        if (name != null && !name.isBlank()) {
            return Bukkit.getOfflinePlayerIfCached(name);
        }
        return null;
    }

    @Override
    public String providerName() {
        return "OnlineMode";
    }
}
