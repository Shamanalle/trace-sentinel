package com.kasper.tracesentinel.bukkit.forensics;

import java.util.function.BooleanSupplier;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

/**
 * Classload-isolated factory for {@link PacketCaptureBridge}.
 * Returns a clean no-op bridge if PacketEvents is absent or disabled in {@code config.yml}.
 */
public final class PacketCaptureBridgeFactory {

    private static final PacketCaptureBridge NO_OP = new PacketCaptureBridge() {
        @Override
        public boolean register() {
            return false;
        }

        @Override
        public void unregister() {
        }

        @Override
        public int getClientProtocolVersion(Player player) {
            return -1;
        }

        @Override
        public boolean isActive() {
            return false;
        }
    };

    private PacketCaptureBridgeFactory() {
    }

    public static PacketCaptureBridge create(
            Plugin plugin,
            PacketCaptureHandler handler,
            BooleanSupplier enabledSupplier
    ) {
        if (!plugin.getConfig().getBoolean("integrations.packetevents", true)) {
            return NO_OP;
        }
        if (!Bukkit.getPluginManager().isPluginEnabled("packetevents")) {
            plugin.getLogger().info("[Forensics] PacketEvents not detected; running in standalone mode (IP forensics, options, resource-pack cache, watchlist & Anti-Raid remain active).");
            return NO_OP;
        }
        try {
            Class.forName("com.github.retrooper.packetevents.PacketEvents");
            return new PacketEventsBridge(plugin, handler, enabledSupplier);
        } catch (Throwable ex) {
            plugin.getLogger().warning("[Forensics] PacketEvents detected, but bridge could not be initialized: " + ex.getMessage());
            return NO_OP;
        }
    }
}
