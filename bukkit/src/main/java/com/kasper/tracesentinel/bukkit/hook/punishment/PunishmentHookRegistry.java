package com.kasper.tracesentinel.bukkit.hook.punishment;

import java.util.Locale;
import java.util.logging.Logger;
import org.bukkit.plugin.Plugin;

/**
 * Selects the active {@link PunishmentHook} backend according to {@code integrations.punishments}.
 * Auto-detection priority: {@code LiteBans -> LibertyBans -> AdvancedBan -> Vanilla}.
 */
public final class PunishmentHookRegistry {

    private PunishmentHookRegistry() {
    }

    public static PunishmentHook resolve(Plugin plugin) {
        Logger log = plugin.getLogger();
        String mode = plugin.getConfig().getString("integrations.punishments", "auto");
        String norm = mode == null ? "auto" : mode.trim().toLowerCase(Locale.ROOT);

        return switch (norm) {
            case "none", "off", "disabled" -> new NoOpPunishmentHook();
            case "vanilla", "bukkit" -> new VanillaBanAdapter();
            case "litebans" -> {
                if (LiteBansAdapter.isPresent()) {
                    yield new LiteBansAdapter();
                }
                log.warning("[Hooks] integrations.punishments=litebans requested, but LiteBans is unavailable; falling back to Vanilla.");
                yield new VanillaBanAdapter();
            }
            case "libertybans" -> {
                if (LibertyBansAdapter.isPresent()) {
                    yield new LibertyBansAdapter();
                }
                log.warning("[Hooks] integrations.punishments=libertybans requested, but LibertyBans is unavailable; falling back to Vanilla.");
                yield new VanillaBanAdapter();
            }
            case "advancedban" -> {
                if (AdvancedBanAdapter.isPresent()) {
                    yield new AdvancedBanAdapter();
                }
                log.warning("[Hooks] integrations.punishments=advancedban requested, but AdvancedBan is unavailable; falling back to Vanilla.");
                yield new VanillaBanAdapter();
            }
            default -> autoDetect();
        };
    }

    private static PunishmentHook autoDetect() {
        if (LiteBansAdapter.isPresent()) {
            return new LiteBansAdapter();
        }
        if (LibertyBansAdapter.isPresent()) {
            return new LibertyBansAdapter();
        }
        if (AdvancedBanAdapter.isPresent()) {
            return new AdvancedBanAdapter();
        }
        return new VanillaBanAdapter();
    }
}
