package com.kasper.tracesentinel.bukkit.hook.papi;

import com.kasper.tracesentinel.bukkit.antiraid.AntiRaidManager;
import com.kasper.tracesentinel.bukkit.forensics.FingerprintCollector;
import com.kasper.tracesentinel.bukkit.i18n.LangManager;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import me.clip.placeholderapi.expansion.PlaceholderExpansion;
import org.bukkit.OfflinePlayer;
import org.bukkit.plugin.Plugin;

/**
 * Classload-isolated PlaceholderAPI expansion ({@code %tracesentinel_*%}).
 * Loaded ONLY by {@link PlaceholderHookRegistrar} when PlaceholderAPI is enabled.
 */
public final class TraceSentinelPlaceholderExpansion extends PlaceholderExpansion {

    private final Plugin plugin;
    private final LangManager lang;
    private final FingerprintCollector collector;
    private final AntiRaidManager antiRaid;

    public TraceSentinelPlaceholderExpansion(
            Plugin plugin,
            LangManager lang,
            FingerprintCollector collector,
            AntiRaidManager antiRaid
    ) {
        this.plugin = plugin;
        this.lang = lang;
        this.collector = collector;
        this.antiRaid = antiRaid;
    }

    @Override
    public String getIdentifier() {
        return "tracesentinel";
    }

    @Override
    public String getAuthor() {
        return "Shamanalle";
    }

    @Override
    public String getVersion() {
        return plugin.getPluginMeta().getVersion();
    }

    @Override
    public boolean persist() {
        return true;
    }

    @Override
    public boolean canRegister() {
        return true;
    }

    @Override
    public String onRequest(OfflinePlayer player, String params) {
        if (params == null || params.isBlank()) {
            return "";
        }
        String key = params.trim().toLowerCase(Locale.ROOT);
        UUID uuid = player != null ? player.getUniqueId() : null;

        return switch (key) {
            case "raid_active" -> String.valueOf(antiRaid != null && antiRaid.isRaidActive());
            case "raid_remaining" -> String.valueOf(antiRaid != null ? antiRaid.getRaidRemainingSeconds() : 0L);
            case "raid_reason" -> antiRaid != null ? antiRaid.getRaidReason() : "";
            case "profiles" -> String.valueOf(collector != null ? collector.getProfileCount() : 0);
            case "cluster_size" -> String.valueOf(collector != null ? collector.getCachedClusterSize(uuid) : 0);
            case "mouse_sens" -> {
                if (collector == null || uuid == null) {
                    yield "N/A";
                }
                Optional<Integer> sens = collector.getMouseSensitivity(uuid);
                yield sens.map(pct -> pct + "%").orElse("N/A");
            }
            case "net_class" -> {
                if (collector == null || uuid == null) {
                    yield lang.raw("net-class.unknown");
                }
                Optional<IpIntelClassifier.NetClass> nc = collector.getPlayerNetClass(uuid);
                yield nc.map(c -> lang.raw(c.i18nKey())).orElse(lang.raw("net-class.unknown"));
            }
            case "blocked_logins" -> String.valueOf(antiRaid != null ? antiRaid.getBlockedPreLogins() : 0L);
            case "blocked_chat" -> String.valueOf(antiRaid != null ? antiRaid.getBlockedChatMessages() : 0L);
            case "kicked_bots" -> String.valueOf(antiRaid != null ? antiRaid.getKickedBots() : 0L);
            case "flagged_bots" -> String.valueOf(antiRaid != null ? antiRaid.getFlaggedBotCount() : 0);
            case "shadow_muted" -> String.valueOf(collector != null && collector.isShadowMuted(uuid));
            case "brand" -> (collector != null && uuid != null) ? collector.getClientBrand(uuid).orElse("") : "";
            default -> null;
        };
    }
}
