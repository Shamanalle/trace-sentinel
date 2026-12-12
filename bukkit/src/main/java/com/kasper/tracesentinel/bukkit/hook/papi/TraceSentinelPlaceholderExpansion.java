package com.kasper.tracesentinel.bukkit.hook.papi;

import com.kasper.tracesentinel.bukkit.antiraid.AntiRaidManager;
import com.kasper.tracesentinel.bukkit.forensics.FingerprintCollector;
import com.kasper.tracesentinel.bukkit.i18n.LangManager;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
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
            case "rtt_min" -> {
                if (collector == null || uuid == null) {
                    yield "N/A";
                }
                int v = collector.getPlayerRttMinMs(uuid);
                yield v > 0 ? (v + "ms") : "N/A";
            }
            case "rtt_med" -> {
                if (collector == null || uuid == null) {
                    yield "N/A";
                }
                int v = collector.getPlayerRttMedMs(uuid);
                yield v > 0 ? (v + "ms") : "N/A";
            }
            case "rtt_jitter" -> {
                if (collector == null || uuid == null) {
                    yield "N/A";
                }
                int v = collector.getPlayerRttJitterMs(uuid);
                yield v >= 0 ? (v + "ms") : "N/A";
            }
            case "geo_rtt_status" -> {
                if (collector == null || uuid == null) {
                    yield lang.raw(IpIntelClassifier.GeoRttStatus.UNKNOWN.i18nKey());
                }
                IpIntelClassifier.GeoRttVerdict verdict = collector.getGeoRttVerdict(uuid);
                yield lang.raw(verdict.status().i18nKey());
            }
            case "tz_estimate" -> {
                if (collector == null || uuid == null) {
                    yield "N/A";
                }
                AltCorrelationEngine.TimezoneEstimate tz = collector.getEstimatedTimezone(uuid);
                yield tz.isAvailable() ? IpIntelClassifier.formatUtcOffset(tz.utcOffsetHours()) : "N/A";
            }
            case "rdns_city" -> (collector != null && uuid != null) ? collector.getPlayerRdnsCity(uuid).orElse("") : "";
            case "handshake_hash" -> (collector != null && uuid != null) ? collector.getHandshakeHash(uuid).orElse("") : "";
            case "login_flags" -> {
                if (collector == null || uuid == null) {
                    yield "";
                }
                Set<String> flags = collector.getLoginAnomalyFlags(uuid);
                yield flags.isEmpty() ? "" : String.join(",", flags);
            }
            case "ip_risk" -> {
                if (collector == null || uuid == null) {
                    yield "N/A";
                }
                int risk = collector.getPlayerIpRiskScore(uuid);
                yield risk >= 0 ? String.valueOf(risk) : "N/A";
            }
            default -> null;
        };
    }
}
