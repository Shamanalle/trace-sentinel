package com.kasper.tracesentinel.bukkit.hook.papi;

import com.kasper.tracesentinel.bukkit.antiraid.AntiRaidManager;
import com.kasper.tracesentinel.bukkit.forensics.FingerprintCollector;
import com.kasper.tracesentinel.bukkit.i18n.LangManager;
import org.bukkit.Bukkit;
import org.bukkit.plugin.Plugin;

/**
 * Classload-isolated PlaceholderAPI registrar returning a safe unregistration handle.
 */
public final class PlaceholderHookRegistrar {

    private static final Runnable NO_OP = () -> {
    };

    private PlaceholderHookRegistrar() {
    }

    public static Runnable tryRegister(
            Plugin plugin,
            LangManager lang,
            FingerprintCollector collector,
            AntiRaidManager antiRaid
    ) {
        if (!plugin.getConfig().getBoolean("integrations.placeholderapi", true)) {
            return NO_OP;
        }
        if (!Bukkit.getPluginManager().isPluginEnabled("PlaceholderAPI")) {
            return NO_OP;
        }
        try {
            Class.forName("me.clip.placeholderapi.expansion.PlaceholderExpansion");
            TraceSentinelPlaceholderExpansion expansion =
                    new TraceSentinelPlaceholderExpansion(plugin, lang, collector, antiRaid);
            if (expansion.register()) {
                plugin.getLogger().info("[Hooks] Registered PlaceholderAPI expansion (%tracesentinel_*%).");
                return () -> {
                    try {
                        expansion.unregister();
                    } catch (Throwable ignored) {
                    }
                };
            }
        } catch (Throwable ex) {
            plugin.getLogger().warning("[Hooks] PlaceholderAPI detected, but expansion failed to register: " + ex.getMessage());
        }
        return NO_OP;
    }
}
