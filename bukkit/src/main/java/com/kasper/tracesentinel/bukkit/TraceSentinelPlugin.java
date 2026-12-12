package com.kasper.tracesentinel.bukkit;

import com.kasper.tracesentinel.api.TraceSentinelAPI;
import com.kasper.tracesentinel.api.event.RaidStateChangeEvent;
import com.kasper.tracesentinel.bukkit.antiraid.AntiRaidManager;
import com.kasper.tracesentinel.bukkit.antiraid.RaidAlertSink;
import com.kasper.tracesentinel.bukkit.forensics.FingerprintCollector;
import com.kasper.tracesentinel.bukkit.hook.auth.AuthHook;
import com.kasper.tracesentinel.bukkit.hook.auth.AuthHookRegistry;
import com.kasper.tracesentinel.bukkit.hook.papi.PlaceholderHookRegistrar;
import com.kasper.tracesentinel.bukkit.hook.punishment.PunishmentHook;
import com.kasper.tracesentinel.bukkit.hook.punishment.PunishmentHookRegistry;
import com.kasper.tracesentinel.bukkit.hook.voice.VoiceHook;
import com.kasper.tracesentinel.bukkit.hook.voice.VoiceHookRegistry;
import com.kasper.tracesentinel.bukkit.i18n.LangManager;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import com.kasper.tracesentinel.common.ip.AsnRules;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import com.kasper.tracesentinel.common.ip.RdnsCityRules;
import com.kasper.tracesentinel.common.report.DossierExporter;
import com.kasper.tracesentinel.common.webhook.DiscordWebhookNotifier;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import org.bukkit.Bukkit;
import org.bukkit.command.PluginCommand;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.plugin.ServicePriority;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Main Paper/Purpur plugin entry point for TraceSentinel.
 *
 * <p>Coordinates biometric alt forensics, global IP/ASN intelligence, stealth OP-only visibility,
 * fail-closed Anti-Raid protection, pluggable soft-depend adapters, Discord webhooks,
 * PlaceholderAPI placeholders, and the public {@link TraceSentinelAPI}.
 */
public final class TraceSentinelPlugin extends JavaPlugin implements TraceSentinelAPI {

    private LangManager langManager;
    private DiscordWebhookNotifier webhookNotifier;
    private PunishmentHook punishmentHook;
    private AuthHook authHook;
    private VoiceHook voiceHook;
    private FingerprintCollector fingerprintCollector;
    private AntiRaidManager antiRaidManager;
    private Runnable papiUnregister = () -> {
    };

    @Override
    public void onEnable() {
        saveDefaultConfig();
        extractDefaultAsnRules();
        extractDefaultRdnsCityRules();

        this.langManager = new LangManager(this);
        this.webhookNotifier = createWebhookNotifier();
        this.punishmentHook = PunishmentHookRegistry.resolve(this);
        this.authHook = AuthHookRegistry.resolve(this);
        this.voiceHook = VoiceHookRegistry.resolve(this);

        this.fingerprintCollector = new FingerprintCollector(
                this,
                langManager,
                webhookNotifier,
                punishmentHook,
                authHook,
                voiceHook,
                this::reloadAll
        );

        RaidAlertSink raidAlertSink = new RaidAlertSink() {
            @Override
            public void onRaidStateChanged(boolean active, String reason, long durationMinutes) {
                Bukkit.getPluginManager().callEvent(new RaidStateChangeEvent(
                        active, reason, durationMinutes, !Bukkit.isPrimaryThread()
                ));
                if (fingerprintCollector != null) {
                    fingerprintCollector.appendForensicsLog(active
                            ? ("RAID_ACTIVATED durationMin=" + durationMinutes + " reason=" + reason)
                            : "RAID_DEACTIVATED");
                }
                if (active && webhookNotifier != null && webhookNotifier.isEnabled()) {
                    String srvName = getConfig().getString("discord-webhook.server-name", "Minecraft Server");
                    Map<String, String> fields = new LinkedHashMap<>();
                    fields.put("Server", srvName != null ? srvName : "Minecraft Server");
                    fields.put("Duration", durationMinutes + " min");
                    fields.put("Reason", (reason == null || reason.isBlank()) ? "Automated detection" : reason);
                    webhookNotifier.sendAlertAsync(new DiscordWebhookNotifier.AlertPayload(
                            DiscordWebhookNotifier.AlertType.RAID_ACTIVATED,
                            "Anti-Raid Shield Activated",
                            "Fail-closed pre-login gate is active; existing players join freely.",
                            fields,
                            0xC0392B,
                            System.currentTimeMillis()
                    ));
                }
            }

            @Override
            public void onRaidBotBlocked(String playerName, String ip, String reason) {
                if (fingerprintCollector != null) {
                    fingerprintCollector.appendForensicsLog(
                            "RAID_BLOCK " + playerName + " ip=" + ip + " reason=" + reason
                    );
                }
            }
        };

        this.antiRaidManager = new AntiRaidManager(
                this,
                langManager,
                authHook,
                fingerprintCollector,
                raidAlertSink
        );
        this.fingerprintCollector.setFlaggedBotChecker(antiRaidManager::isFlaggedBot);
        this.antiRaidManager.start();
        this.authHook.registerRegistrationListener(this, antiRaidManager::onAccountRegistered);

        var pm = Bukkit.getPluginManager();
        pm.registerEvents(fingerprintCollector, this);
        pm.registerEvents(antiRaidManager, this);

        PluginCommand traceCmd = getCommand("trace");
        if (traceCmd != null) {
            traceCmd.setExecutor(fingerprintCollector);
            traceCmd.setTabCompleter(fingerprintCollector);
        }
        PluginCommand antiRaidCmd = getCommand("antiraid");
        if (antiRaidCmd != null) {
            antiRaidCmd.setExecutor(antiRaidManager);
            antiRaidCmd.setTabCompleter(antiRaidManager);
        }

        TraceSentinelAPI.setInstance(this);
        Bukkit.getServicesManager().register(TraceSentinelAPI.class, this, this, ServicePriority.Normal);

        this.papiUnregister = PlaceholderHookRegistrar.tryRegister(
                this, langManager, fingerprintCollector, antiRaidManager
        );

        getLogger().info("TraceSentinel v" + getPluginMeta().getVersion() + " enabled"
                + " [locale=" + langManager.getLocale()
                + ", packetevents=" + fingerprintCollector.isPacketEventsActive()
                + ", punishments=" + punishmentHook.providerName()
                + ", auth=" + authHook.providerName()
                + ", voice=" + voiceHook.providerName() + "].");
    }

    @Override
    public void onDisable() {
        TraceSentinelAPI.setInstance(null);
        Bukkit.getServicesManager().unregisterAll(this);

        if (papiUnregister != null) {
            papiUnregister.run();
            papiUnregister = () -> {
            };
        }
        if (authHook != null) {
            authHook.shutdown();
        }
        if (voiceHook != null) {
            voiceHook.shutdown();
        }
        if (antiRaidManager != null) {
            antiRaidManager.shutdown();
        }
        if (fingerprintCollector != null) {
            fingerprintCollector.shutdown();
        }
        if (webhookNotifier != null) {
            webhookNotifier.shutdown();
        }
    }

    /**
     * Reloads {@code config.yml}, active language file, custom {@code asn-rules.yml},
     * Discord webhook configuration, forensics settings, and Anti-Raid thresholds.
     */
    public void reloadAll() {
        reloadConfig();
        extractDefaultAsnRules();
        extractDefaultRdnsCityRules();
        langManager.reload(getConfig().getString("language", LangManager.DEFAULT_LOCALE));
        reconfigureWebhookNotifier();
        if (fingerprintCollector != null) {
            fingerprintCollector.reloadConfig();
        }
        if (antiRaidManager != null) {
            antiRaidManager.reloadConfig();
        }
    }

    public LangManager getLangManager() {
        return langManager;
    }

    public FingerprintCollector getFingerprintCollector() {
        return fingerprintCollector;
    }

    public AntiRaidManager getAntiRaidManager() {
        return antiRaidManager;
    }

    private void extractDefaultAsnRules() {
        extractBundledResource(AsnRules.class, "/asn-rules.yml", "asn-rules.yml");
    }

    private void extractDefaultRdnsCityRules() {
        extractBundledResource(RdnsCityRules.class, "/rdns-cities.yml", "rdns-cities.yml");
    }

    private void extractBundledResource(Class<?> anchor, String resourcePath, String fileName) {
        Path dataDir = getDataFolder().toPath();
        Path target = dataDir.resolve(fileName);
        if (Files.exists(target)) {
            return;
        }
        try {
            Files.createDirectories(dataDir);
            try (InputStream in = anchor.getResourceAsStream(resourcePath)) {
                if (in != null) {
                    Files.copy(in, target);
                }
            }
        } catch (Throwable ex) {
            getLogger().warning("[Config] Could not extract default " + fileName + ": " + ex.getMessage());
        }
    }

    private DiscordWebhookNotifier createWebhookNotifier() {
        FileConfiguration cfg = getConfig();
        String url = cfg.getString("discord-webhook.url", "");
        boolean enabled = cfg.getBoolean("discord-webhook.enabled", false);
        Set<DiscordWebhookNotifier.AlertType> types = readWebhookAlertTypes(cfg);
        DiscordWebhookNotifier notifier = new DiscordWebhookNotifier(url, types, getLogger());
        notifier.reconfigure(url, enabled && !types.isEmpty(), types);
        return notifier;
    }

    private void reconfigureWebhookNotifier() {
        if (webhookNotifier == null) {
            return;
        }
        FileConfiguration cfg = getConfig();
        String url = cfg.getString("discord-webhook.url", "");
        boolean enabled = cfg.getBoolean("discord-webhook.enabled", false);
        Set<DiscordWebhookNotifier.AlertType> types = readWebhookAlertTypes(cfg);
        webhookNotifier.reconfigure(url, enabled && !types.isEmpty(), types);
    }

    private static Set<DiscordWebhookNotifier.AlertType> readWebhookAlertTypes(FileConfiguration cfg) {
        EnumSet<DiscordWebhookNotifier.AlertType> types = EnumSet.noneOf(DiscordWebhookNotifier.AlertType.class);
        if (cfg.getBoolean("discord-webhook.notify-alt-match", true)) {
            types.add(DiscordWebhookNotifier.AlertType.ALT_MATCH);
        }
        if (cfg.getBoolean("discord-webhook.notify-ban-evasion", true)) {
            types.add(DiscordWebhookNotifier.AlertType.BAN_EVASION);
        }
        if (cfg.getBoolean("discord-webhook.notify-vpn-join", false)) {
            types.add(DiscordWebhookNotifier.AlertType.VPN_JOIN);
        }
        if (cfg.getBoolean("discord-webhook.notify-brand-spoof", true)) {
            types.add(DiscordWebhookNotifier.AlertType.BRAND_SPOOF);
        }
        if (cfg.getBoolean("discord-webhook.notify-watchlist", true)) {
            types.add(DiscordWebhookNotifier.AlertType.WATCHLIST_TRIGGER);
        }
        if (cfg.getBoolean("discord-webhook.notify-raid-activated", true)) {
            types.add(DiscordWebhookNotifier.AlertType.RAID_ACTIVATED);
        }
        if (cfg.getBoolean("discord-webhook.notify-geo-rtt-mismatch", true)) {
            types.add(DiscordWebhookNotifier.AlertType.GEO_RTT_MISMATCH);
        }
        if (cfg.getBoolean("discord-webhook.notify-network-surge", true)) {
            types.add(DiscordWebhookNotifier.AlertType.NETWORK_SURGE);
        }
        if (cfg.getBoolean("discord-webhook.notify-bot-handshake", true)) {
            types.add(DiscordWebhookNotifier.AlertType.BOT_HANDSHAKE);
        }
        return types;
    }

    // =========================================================================
    // TraceSentinelAPI implementation
    // =========================================================================

    @Override
    public Optional<AltCorrelationEngine.ProfileView> getProfile(UUID uuid) {
        return fingerprintCollector != null ? fingerprintCollector.getProfileView(uuid) : Optional.empty();
    }

    @Override
    public Optional<AltCorrelationEngine.ProfileView> getProfile(String name) {
        return fingerprintCollector != null ? fingerprintCollector.getProfileView(name) : Optional.empty();
    }

    @Override
    public List<AltCorrelationEngine.CorrelationResult> getAltMatches(UUID uuid, int limit) {
        return fingerprintCollector != null ? fingerprintCollector.getAltMatches(uuid, limit) : List.of();
    }

    @Override
    public AltCorrelationEngine.ClusterInfo getCluster(UUID uuid) {
        return fingerprintCollector != null
                ? fingerprintCollector.getCluster(uuid)
                : new AltCorrelationEngine.ClusterInfo(Set.of(), 0, false, false, List.of());
    }

    @Override
    public Optional<AltCorrelationEngine.CorrelationResult> compare(UUID first, UUID second) {
        return fingerprintCollector != null ? fingerprintCollector.compareProfiles(first, second) : Optional.empty();
    }

    @Override
    public Optional<IpIntelClassifier.IpIntelRecord> getIpIntel(String ip) {
        return fingerprintCollector != null ? fingerprintCollector.getIpIntel(ip) : Optional.empty();
    }

    @Override
    public boolean isRaidActive() {
        return antiRaidManager != null && antiRaidManager.isRaidActive();
    }

    @Override
    public long getRaidRemainingSeconds() {
        return antiRaidManager != null ? antiRaidManager.getRaidRemainingSeconds() : 0L;
    }

    @Override
    public boolean isFlaggedBot(UUID uuid) {
        return antiRaidManager != null && antiRaidManager.isFlaggedBot(uuid);
    }

    @Override
    public boolean isShadowMuted(UUID uuid) {
        return fingerprintCollector != null && fingerprintCollector.isShadowMuted(uuid);
    }

    @Override
    public Optional<Integer> getMouseSensitivity(UUID uuid) {
        return fingerprintCollector != null ? fingerprintCollector.getMouseSensitivity(uuid) : Optional.empty();
    }

    @Override
    public CompletableFuture<Path> exportDossier(UUID uuid, DossierExporter.Format format) {
        if (fingerprintCollector == null) {
            return CompletableFuture.failedFuture(new IllegalStateException("TraceSentinel forensics is not initialized"));
        }
        return fingerprintCollector.exportDossierAsync(uuid, format);
    }

    @Override
    public int getProfileCount() {
        return fingerprintCollector != null ? fingerprintCollector.getProfileCount() : 0;
    }

    @Override
    public IpIntelClassifier.GeoRttVerdict getGeoRttVerdict(UUID uuid) {
        return fingerprintCollector != null
                ? fingerprintCollector.getGeoRttVerdict(uuid)
                : IpIntelClassifier.GeoRttVerdict.UNKNOWN;
    }

    @Override
    public AltCorrelationEngine.TimezoneEstimate getEstimatedTimezone(UUID uuid) {
        return fingerprintCollector != null
                ? fingerprintCollector.getEstimatedTimezone(uuid)
                : AltCorrelationEngine.TimezoneEstimate.UNKNOWN;
    }

    @Override
    public Optional<String> getHandshakeHash(UUID uuid) {
        return fingerprintCollector != null ? fingerprintCollector.getHandshakeHash(uuid) : Optional.empty();
    }

    @Override
    public Set<String> getLoginAnomalyFlags(UUID uuid) {
        return fingerprintCollector != null ? fingerprintCollector.getLoginAnomalyFlags(uuid) : Set.of();
    }

    @Override
    public int getSubnet20SurgeCount(String ip) {
        return fingerprintCollector != null ? fingerprintCollector.getSubnet20SurgeCount(ip) : 0;
    }

    @Override
    public int getAsnSurgeCount(String asn) {
        return fingerprintCollector != null ? fingerprintCollector.getAsnSurgeCount(asn) : 0;
    }
}
