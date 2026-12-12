package com.kasper.tracesentinel.bukkit.forensics;

import com.destroystokyo.paper.ClientOption;
import com.destroystokyo.paper.SkinParts;
import com.destroystokyo.paper.event.player.PlayerClientOptionsChangeEvent;
import com.kasper.tracesentinel.api.event.AltMatchDetectedEvent;
import com.kasper.tracesentinel.api.event.BanEvasionDetectedEvent;
import com.kasper.tracesentinel.api.event.WatchlistTriggeredEvent;
import com.kasper.tracesentinel.bukkit.antiraid.AntiRaidManager;
import com.kasper.tracesentinel.bukkit.antiraid.ShadowMuteProvider;
import com.kasper.tracesentinel.bukkit.hook.auth.AuthHook;
import com.kasper.tracesentinel.bukkit.hook.punishment.PunishmentHook;
import com.kasper.tracesentinel.bukkit.hook.voice.VoiceHook;
import com.kasper.tracesentinel.bukkit.i18n.LangManager;
import com.kasper.tracesentinel.bukkit.ui.ChatUi;
import com.kasper.tracesentinel.common.biometrics.MouseSensitivityAnalyzer;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import com.kasper.tracesentinel.common.ip.AsnRules;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import com.kasper.tracesentinel.common.ip.NetworkSurgeTracker;
import com.kasper.tracesentinel.common.ip.RdnsCityRules;
import com.kasper.tracesentinel.common.report.DossierExporter;
import com.kasper.tracesentinel.common.storage.ForensicsStore;
import com.kasper.tracesentinel.common.webhook.DiscordWebhookNotifier;
import io.papermc.paper.event.player.AsyncChatEvent;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.HoverEvent;
import net.kyori.adventure.text.format.TextColor;
import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.command.RemoteConsoleCommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerChangedWorldEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerCommandSendEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerResourcePackStatusEvent;
import org.bukkit.event.player.PlayerTeleportEvent;
import org.bukkit.inventory.MainHand;
import org.bukkit.plugin.Plugin;
import org.bukkit.scheduler.BukkitTask;

/**
 * Core Bukkit/Paper forensics collector, stealth command cloaker, watchlist enforcer,
 * and {@code /trace} command handler for TraceSentinel.
 *
 * <p>Architectural guarantees:
 * <ul>
 *   <li>Zero main-thread or Netty blocking (bounded worker pool + dedicated SQLite WAL writer thread).</li>
 *   <li>Zero-allocation {@link MouseSensitivityAnalyzer.SessionSampler} on rotation packets.</li>
 *   <li>Never inspects server-populated Bukkit listening plugin channels (pure C2S channels via PacketEvents only).</li>
 *   <li>Clean startup with or without PacketEvents, Simple Voice Chat, PlaceholderAPI, auth, or punishment plugins.</li>
 * </ul>
 */
public final class FingerprintCollector implements Listener, CommandExecutor, TabCompleter, ShadowMuteProvider, PacketCaptureHandler {

    public static final String PERMISSION = "tracesentinel.forensics";
    public static final String PERMISSION_ADMIN = "tracesentinel.admin";

    public enum WatchAction {
        ALERT("watch-action.alert"),
        MUTE("watch-action.mute"),
        KICK("watch-action.kick");

        private final String i18nKey;

        WatchAction(String i18nKey) {
            this.i18nKey = i18nKey;
        }

        public String i18nKey() {
            return i18nKey;
        }

        static WatchAction parse(String raw) {
            if (raw == null) {
                return null;
            }
            return switch (raw.trim().toUpperCase(Locale.ROOT)) {
                case "ALERT", "WARN", "WATCH" -> ALERT;
                case "MUTE", "SHADOW", "SHADOWMUTE" -> MUTE;
                case "KICK", "BAN", "BLOCK" -> KICK;
                default -> null;
            };
        }
    }

    public static final class WatchRule {
        final String key;
        final WatchAction action;
        final String reason;
        final String addedBy;
        final long addedAt;

        WatchRule(String key, WatchAction action, String reason, String addedBy, long addedAt) {
            this.key = key;
            this.action = action;
            this.reason = reason;
            this.addedBy = addedBy;
            this.addedAt = addedAt;
        }
    }

    /** Thread-safe in-memory player profile synchronized with {@link ForensicsStore}. */
    static final class Profile {
        final UUID uuid;
        volatile String lastName = "";
        final Set<String> names = Collections.synchronizedSet(new LinkedHashSet<>());
        final Map<String, AltCorrelationEngine.IpUsage> ips = new ConcurrentHashMap<>();
        volatile String lastIp = "";
        volatile String brand = "";
        volatile boolean brandSpoofed = false;
        volatile int proto = 0;
        volatile String hostnameRaw = "";
        volatile String hostnameNorm = "";
        final Set<String> sessionMods = Collections.synchronizedSet(new TreeSet<>());
        final Set<String> lifetimeMods = Collections.synchronizedSet(new TreeSet<>());
        volatile String locale = "";
        volatile int viewDistance = 0;
        volatile int skinParts = -1;
        volatile String mainHand = "";
        volatile String particleVisibility = "";
        volatile String chatVisibility = "";
        volatile boolean chatColors = true;
        volatile boolean textFiltering = false;
        volatile boolean allowsListing = true;
        volatile int sensModePct = -1;
        volatile double sensRaw = -1.0;
        volatile double sensConf = 0.0;
        volatile int sensSamples = 0;
        volatile int[] sensHistory = new int[0];
        volatile long firstPackDlMs = -1L;
        volatile String firstPackSha1 = "";
        volatile String firstPackCachedTier = "";
        volatile long packAcceptMs = -1L;
        volatile long packDownloadMs = -1L;
        volatile long packApplyMs = -1L;
        volatile long lastPackLoadMs = -1L;
        volatile long minPackLoadMs = -1L;
        volatile boolean voiceInstalled = false;
        volatile boolean voiceConnected = false;
        volatile boolean voiceDisabled = false;
        volatile String loginStartUuid = "";
        final int[] activeHours = new int[24];
        volatile String fingerprintHash = "";
        volatile String rttIp = "";
        volatile int rttMinMs = -1;
        volatile int rttMedMs = -1;
        volatile int rttJitterMs = -1;
        volatile int rttSamples = 0;
        volatile String handshakeSeq = "";
        volatile String handshakeSeqHash = "";
        volatile String loginBotFlags = "";
        volatile long firstSeen = 0L;
        volatile long lastSeen = 0L;
        volatile int joins = 0;
        volatile long accountCreatedAt = 0L;

        // Cross-plugin non-secret enrichment (refreshed asynchronously)
        volatile String linkedDiscordId = "";
        volatile String linkedEmail = "";
        volatile String authLastIp = "";
        volatile boolean activeBan = false;
        volatile String activeBanReason = "";
        final Set<String> punishmentHistoryIps = ConcurrentHashMap.newKeySet();
        volatile long crossEnrichedAt = 0L;

        Profile(UUID uuid) {
            this.uuid = uuid;
        }
    }

    private static final class PreJoinBuffer {
        final long createdAt = System.currentTimeMillis();
        volatile String ip = "";
        volatile String rawHostPort = "";
        volatile String hostnameNorm = "";
        volatile int proto = 0;
        volatile String loginStartUuid = "";
        volatile String brand = "";
        final Set<String> trueC2sChannels = Collections.synchronizedSet(new LinkedHashSet<>());
        final List<String> cfgPacketOrder = Collections.synchronizedList(new ArrayList<>(12));
        volatile boolean sawKnownPacks = false;
        volatile boolean sawClientSettingsInCfg = false;
        volatile boolean sawBrandInCfg = false;
        volatile boolean sawRegisterInCfg = false;

        void recordCfgStep(String code) {
            if (code == null || code.isEmpty()) {
                return;
            }
            synchronized (cfgPacketOrder) {
                if (cfgPacketOrder.size() < 12 && !cfgPacketOrder.contains(code)) {
                    cfgPacketOrder.add(code);
                }
            }
        }

        String buildHandshakeSeq() {
            synchronized (cfgPacketOrder) {
                if (cfgPacketOrder.isEmpty()) {
                    return "";
                }
                return "C:" + String.join(",", cfgPacketOrder);
            }
        }
    }

    private static final class ActiveSession {
        final UUID uuid;
        final long joinTs;
        final String ip;
        final boolean isFreshAccount;
        final MouseSensitivityAnalyzer.SessionSampler sensSampler = new MouseSensitivityAnalyzer.SessionSampler();
        final Set<String> trueC2sChannels = Collections.synchronizedSet(new LinkedHashSet<>());
        volatile boolean suppressMouseSampling = false;
        volatile long lastActiveInputMs;
        volatile int activeSeconds = 0;
        volatile long lastHourBucket = -1L;
        volatile UUID expectedPackId;
        volatile String expectedPackSha1 = "";
        volatile long packSentMs = -1L;
        volatile long packAcceptAtMs = -1L;
        volatile long packDownloadAtMs = -1L;
        volatile long sessionPackDlMs = -1L;
        volatile boolean packAcceptedRecorded = false;
        volatile boolean packDownloadedRecorded = false;
        volatile boolean packLoadedRecorded = false;
        final AtomicInteger playRegisterPackets = new AtomicInteger(0);
        volatile int playBrandChanges = 0;
        volatile long lastBrandChangeMs = 0L;
        volatile long lastOptionsSaveMs = 0L;

        // Sliding 36-sample RTT ring buffer (sampled every 5s after 8s warmup)
        final int[] rttRing = new int[36];
        int rttRingCount = 0;
        int rttRingCursor = 0;
        volatile boolean hasPreJoinBuf = false;
        volatile boolean sawKnownPacks = false;
        volatile boolean rttMismatchAlerted = false;

        ActiveSession(UUID uuid, long joinTs, String ip, boolean isFreshAccount) {
            this.uuid = uuid;
            this.joinTs = joinTs;
            this.ip = ip;
            this.isFreshAccount = isFreshAccount;
            this.lastActiveInputMs = joinTs;
        }

        synchronized boolean recordRttSample(int pingMs, Profile p) {
            if (p == null || pingMs <= 0 || pingMs >= 5000) {
                return false;
            }
            if (!ip.isEmpty() && !ip.equals(p.rttIp)) {
                p.rttIp = ip;
                p.rttMinMs = -1;
                p.rttMedMs = -1;
                p.rttJitterMs = -1;
                p.rttSamples = 0;
                rttRingCount = 0;
                rttRingCursor = 0;
                rttMismatchAlerted = false;
            }
            rttRing[rttRingCursor] = pingMs;
            rttRingCursor = (rttRingCursor + 1) % rttRing.length;
            if (rttRingCount < rttRing.length) {
                rttRingCount++;
            }
            int[] sorted = new int[rttRingCount];
            System.arraycopy(rttRing, 0, sorted, 0, rttRingCount);
            Arrays.sort(sorted);
            int min = sorted[0];
            int med = sorted[rttRingCount / 2];
            int[] absDevs = new int[rttRingCount];
            for (int i = 0; i < rttRingCount; i++) {
                absDevs[i] = Math.abs(sorted[i] - med);
            }
            Arrays.sort(absDevs);
            int mad = absDevs[rttRingCount / 2];

            p.rttIp = ip;
            p.rttMinMs = (p.rttMinMs <= 0) ? min : Math.min(p.rttMinMs, min);
            p.rttMedMs = med;
            p.rttJitterMs = mad;
            p.rttSamples = Math.min(9999, p.rttSamples + 1);
            return rttRingCount == 5 || (rttRingCount > 0 && (p.rttSamples % 6 == 0));
        }
    }

    private record RecentQuit(UUID uuid, String name, String ip, long quitTs, Set<String> mods, int sensPct, String hostRaw) {
    }

    private record PreLoginInfo(String ip, String name, long ts) {
    }

    private static final Set<String> CORE_FORENSICS_COMMANDS = Set.of(
            "trace", "fp", "fingerprint", "fcheck", "tracesentinel",
            "tracesentinel:trace", "tracesentinel:fp", "tracesentinel:fingerprint",
            "tracesentinel:fcheck", "tracesentinel:tracesentinel"
    );

    private static final Set<String> EXTERNAL_IP_COMMANDS = Set.of(
            "dupeip", "ldupeip", "alts", "checkalts", "listalts",
            "litebans:dupeip", "litebans:ldupeip", "litebans:alts", "litebans:checkalts", "litebans:listalts",
            "libertybans:alts", "libertybans:dupeip",
            "advancedban:check",
            "ipreport", "lipreport", "litebans:ipreport", "litebans:lipreport",
            "iphistory", "liphistory", "iphist", "litebans:iphistory", "litebans:liphistory", "litebans:iphist",
            "geoip", "lgeoip", "geo", "litebans:geoip", "litebans:lgeoip", "litebans:geo"
    );

    private static final Set<String> SENSITIVE_COMMANDS = Set.of(
            "login", "l", "log", "register", "reg",
            "changepass", "changepassword", "cp", "pass", "password", "passchange",
            "unreg", "unregister", "nlogin", "authme", "pin", "premium", "cracked",
            "account", "acc", "2fa", "tfa", "twofa", "code", "recover",
            "email", "discord", "verify", "link", "unlink", "totp", "tg", "telegram",
            "код", "защита", "пароль", "логин", "рег", "регистрация", "сменитьпароль"
    );

    private static final long CROSS_ENRICH_TTL_MS = 5L * 60_000L;
    private static final long PAIR_ALERT_COOLDOWN_MS = 6L * 3_600_000L;
    private static final long HANDOFF_WINDOW_MS = 180_000L;
    private static final int MAX_PREJOIN_ENTRIES = 512;
    private static final int MAX_RECENT_QUITS = 128;
    private static final int MAX_PLAY_REGISTER_PACKETS = 8;
    private static final int MAX_PLAY_BRAND_CHANGES = 2;
    private static final long BRAND_CHANGE_COOLDOWN_MS = 10_000L;
    private static final long OPTIONS_SAVE_THROTTLE_MS = 5_000L;
    private static final int MAX_WORKER_QUEUE = 512;
    private static final ClientOption<?> PARTICLE_VISIBILITY_OPTION = resolveOptionalClientOption("PARTICLE_VISIBILITY");

    private static ClientOption<?> resolveOptionalClientOption(String fieldName) {
        try {
            Object val = ClientOption.class.getField(fieldName).get(null);
            return val instanceof ClientOption<?> opt ? opt : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private final Plugin plugin;
    private final LangManager lang;
    private final DiscordWebhookNotifier webhookNotifier;
    private final ForensicsStore store;
    private final Runnable reloadCallback;

    private volatile PunishmentHook punishmentHook;
    private volatile AuthHook authHook;
    private volatile VoiceHook voiceHook;
    private volatile Predicate<UUID> flaggedBotChecker = uuid -> false;

    private volatile IpIntelClassifier ipClassifier;
    private volatile DateTimeFormatter timeFmt = DateTimeFormatter.ofPattern("dd.MM HH:mm:ss").withZone(ZoneOffset.UTC);

    private final ExecutorService workerExecutor = new ThreadPoolExecutor(
            2, 2, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(MAX_WORKER_QUEUE),
            r -> {
                Thread th = new Thread(r, "TraceSentinel-ForensicsWorker");
                th.setDaemon(true);
                return th;
            },
            new ThreadPoolExecutor.DiscardPolicy()
    );

    private final Map<UUID, Profile> profiles = new ConcurrentHashMap<>();
    private final Map<String, IpIntelClassifier.IpIntelRecord> ipIntelCache = new ConcurrentHashMap<>();
    private final Map<String, Long> ipIntelFailedAt = new ConcurrentHashMap<>();
    private final Set<String> ipIntelInFlight = ConcurrentHashMap.newKeySet();
    private final Map<String, WatchRule> watchlist = new ConcurrentHashMap<>();
    private final Map<String, AltCorrelationEngine.PairTemporalStats> temporalPairs = new ConcurrentHashMap<>();
    private final Map<String, Long> coOnlineLastTouchMs = new ConcurrentHashMap<>();
    private final Map<String, ForensicsStore.LoadedStaffLink> staffLinks = new ConcurrentHashMap<>();
    private final Map<UUID, Integer> cachedClusterSizes = new ConcurrentHashMap<>();

    private final Map<Object, PreJoinBuffer> preJoinByChannel = new ConcurrentHashMap<>();
    private final Map<UUID, PreJoinBuffer> preJoinByUuid = new ConcurrentHashMap<>();
    private final Map<UUID, PreLoginInfo> preLogins = new ConcurrentHashMap<>();
    private final Map<UUID, ActiveSession> activeSessions = new ConcurrentHashMap<>();
    private final Map<UUID, RecentQuit> recentQuits = new ConcurrentHashMap<>();

    private final Set<UUID> shadowMuted = ConcurrentHashMap.newKeySet();
    private final Set<UUID> alertedWatchThisSession = ConcurrentHashMap.newKeySet();
    private final Set<UUID> vpnAlertedThisSession = ConcurrentHashMap.newKeySet();
    private final Set<UUID> spoofAlertedThisSession = ConcurrentHashMap.newKeySet();
    private final Set<UUID> packAlertedThisSession = ConcurrentHashMap.newKeySet();
    private final Map<String, Long> pairAlertCooldowns = new ConcurrentHashMap<>();
    private final Map<String, Long> ipDeepCheckAttemptedAt = new ConcurrentHashMap<>();
    private final NetworkSurgeTracker surgeTracker = new NetworkSurgeTracker();
    private final AtomicInteger zoomTickCounter = new AtomicInteger(0);
    private final AtomicBoolean autoServerCoordsRequested = new AtomicBoolean(false);
    private volatile IpIntelClassifier.ServerCoords cachedAutoServerCoords;
    private final Deque<UUID> recentOrder = new ArrayDeque<>();

    private volatile AltCorrelationEngine.CorpusStats cachedCorpus;
    private volatile long corpusBuiltAtMs = 0L;
    private final AtomicInteger profileMutationsSinceCorpus = new AtomicInteger(0);

    private volatile PacketCaptureBridge packetBridge;
    private BukkitTask activityTickerTask;
    private BukkitTask zoomCheckTask;

    // Configuration flags (reloaded cleanly)
    private volatile boolean enabled = true;
    private volatile boolean stealthOpOnlyForensics = true;
    private volatile Set<String> hiddenCommands = CORE_FORENSICS_COMMANDS;
    private volatile int twinAlertThreshold = 80;
    private volatile int banEvasionAlertThreshold = 70;
    private volatile boolean alertVpnNewPlayers = true;
    private volatile boolean alertBrandSpoof = true;
    private volatile boolean collectMouseSensitivity = true;
    private volatile boolean collectResourcePackCache = true;
    private volatile boolean packAnomalyEnabled = true;
    private volatile long packFakeApplyMs = 10L;
    private volatile long packFastApplyMs = 35L;
    private volatile boolean surgeEnabled = true;
    private volatile int surgeWindowMinutes = 30;
    private volatile int surgeFreshThreshold = 4;
    private volatile boolean ipIntelEnabled = true;
    private volatile boolean geoRttEnabled = true;
    private volatile long ipIntelTtlMs = 7L * 24L * 3_600_000L;
    private volatile long ipIntelFailTtlMs = 5L * 60_000L;
    private volatile String exportDirectory = "exports";
    private volatile String serverName = "Minecraft Server";

    public FingerprintCollector(
            Plugin plugin,
            LangManager lang,
            DiscordWebhookNotifier webhookNotifier,
            PunishmentHook punishmentHook,
            AuthHook authHook,
            VoiceHook voiceHook,
            Runnable reloadCallback
    ) {
        this.plugin = plugin;
        this.lang = lang;
        this.webhookNotifier = webhookNotifier;
        this.punishmentHook = punishmentHook;
        this.authHook = authHook;
        this.voiceHook = voiceHook;
        this.reloadCallback = reloadCallback;

        ZoneId zone = parseZoneId(plugin.getConfig().getString("forensics.log-timezone", "UTC"));
        this.store = new ForensicsStore(
                plugin.getDataFolder().toPath(),
                plugin.getLogger(),
                plugin.getClass().getClassLoader(),
                zone
        );

        reloadConfig();
        loadFromStore();
        installPacketBridge();
        startVoiceHook();
        startBackgroundTickers();
    }

    public void setFlaggedBotChecker(Predicate<UUID> checker) {
        this.flaggedBotChecker = checker != null ? checker : uuid -> false;
    }

    public void updateHooks(PunishmentHook punishmentHook, AuthHook authHook, VoiceHook voiceHook) {
        this.punishmentHook = punishmentHook;
        this.authHook = authHook;
        this.voiceHook = voiceHook;
        startVoiceHook();
    }

    public void reloadConfig() {
        FileConfiguration cfg = plugin.getConfig();
        this.enabled = cfg.getBoolean("forensics.enabled", true);
        this.stealthOpOnlyForensics = cfg.getBoolean("stealth.op-only-forensics", true);
        boolean hideExternal = cfg.getBoolean("stealth.hide-external-ip-commands", true);

        Set<String> hidden = new HashSet<>(CORE_FORENSICS_COMMANDS);
        if (hideExternal) {
            hidden.addAll(EXTERNAL_IP_COMMANDS);
        }
        addCustomHiddenCommands(hidden, cfg.getStringList("stealth.extra-hidden-commands"));
        addCustomHiddenCommands(hidden, cfg.getStringList("stealth.hidden-commands"));
        this.hiddenCommands = Collections.unmodifiableSet(hidden);

        this.twinAlertThreshold = Math.max(60, Math.min(100, cfg.getInt("forensics.twin-alert-threshold", 80)));
        this.banEvasionAlertThreshold = Math.max(55, Math.min(95, cfg.getInt("forensics.ban-evasion-threshold", 70)));
        this.alertVpnNewPlayers = cfg.getBoolean("forensics.alert-vpn-new-players", true);
        this.alertBrandSpoof = cfg.getBoolean("forensics.alert-brand-spoof", true);
        this.collectMouseSensitivity = cfg.getBoolean("forensics.collect-mouse-sensitivity", true);
        this.collectResourcePackCache = cfg.getBoolean("forensics.collect-resource-pack-cache", true);
        this.packAnomalyEnabled = cfg.getBoolean("forensics.pack-anomaly.enabled", true);
        this.packFakeApplyMs = Math.max(1L, Math.min(500L, cfg.getLong("forensics.pack-anomaly.fake-apply-ms", 10L)));
        this.packFastApplyMs = Math.max(this.packFakeApplyMs, Math.min(2000L, cfg.getLong("forensics.pack-anomaly.fast-apply-ms", 35L)));

        this.surgeEnabled = cfg.getBoolean("forensics.surge.enabled", true);
        this.surgeWindowMinutes = Math.max(5, Math.min(180, cfg.getInt("forensics.surge.window-minutes", 30)));
        this.surgeFreshThreshold = Math.max(2, Math.min(50, cfg.getInt("forensics.surge.fresh-joins-threshold", 4)));
        this.surgeTracker.configure(this.surgeWindowMinutes * 60_000L, this.surgeFreshThreshold);

        ZoneId zone = parseZoneId(cfg.getString("forensics.log-timezone", "UTC"));
        this.timeFmt = DateTimeFormatter.ofPattern("dd.MM HH:mm:ss").withZone(zone);

        String exportDirCfg = cfg.getString("forensics.export-directory", "exports");
        this.exportDirectory = (exportDirCfg == null || exportDirCfg.isBlank()) ? "exports" : exportDirCfg.trim();
        String srvNameCfg = cfg.getString("discord-webhook.server-name", "Minecraft Server");
        this.serverName = (srvNameCfg == null || srvNameCfg.isBlank()) ? "Minecraft Server" : srvNameCfg.trim();

        this.ipIntelEnabled = cfg.getBoolean("ip-intel.enabled", true);
        this.geoRttEnabled = cfg.getBoolean("ip-intel.geo-rtt.enabled", true);
        this.ipIntelTtlMs = Math.max(1, cfg.getInt("ip-intel.cache-ttl-days", 7)) * 24L * 3_600_000L;
        this.ipIntelFailTtlMs = Math.max(1, cfg.getInt("ip-intel.retry-failed-minutes", 5)) * 60_000L;

        int reqPerMin = Math.max(1, cfg.getInt("ip-intel.requests-per-minute", 30));
        int burst = Math.max(1, cfg.getInt("ip-intel.burst-capacity", 10));
        AsnRules rules = loadAsnRules(cfg.getString("ip-intel.custom-asn-rules-file", "asn-rules.yml"));
        RdnsCityRules rdnsRules = loadRdnsCityRules(cfg.getString("ip-intel.custom-rdns-cities-file", "rdns-cities.yml"));

        IpIntelClassifier classifier = new IpIntelClassifier(
                rules,
                rdnsRules,
                System::nanoTime,
                () -> LocalDate.now(ZoneOffset.UTC).toEpochDay(),
                burst,
                reqPerMin / 60.0
        );
        boolean proxyCheckEnabled = cfg.getBoolean("ip-intel.proxycheck.enabled", true);
        String proxyCheckApiKey = cfg.getString("ip-intel.proxycheck.api-key", "");
        int pcFree = Math.max(0, cfg.getInt("ip-intel.proxycheck.daily-limit-free", IpIntelClassifier.DEFAULT_PROXYCHECK_DAILY_FREE));
        int pcKeyed = Math.max(0, cfg.getInt("ip-intel.proxycheck.daily-limit-keyed", IpIntelClassifier.DEFAULT_PROXYCHECK_DAILY_KEYED));
        classifier.configureProxyCheck(proxyCheckEnabled, proxyCheckApiKey, pcFree, pcKeyed);

        String serverLocMode = cfg.getString("ip-intel.geo-rtt.server-location", "auto");
        double manualLat = cfg.getDouble("ip-intel.geo-rtt.server-lat", 0.0);
        double manualLon = cfg.getDouble("ip-intel.geo-rtt.server-lon", 0.0);
        if (IpIntelClassifier.hasValidCoords(manualLat, manualLon)) {
            classifier.setServerCoords(manualLat, manualLon);
        }
        boolean autoLocate = serverLocMode == null || serverLocMode.isBlank() || "auto".equalsIgnoreCase(serverLocMode.trim());
        if (autoLocate && this.cachedAutoServerCoords != null && this.cachedAutoServerCoords.isValid()) {
            classifier.setServerCoords(this.cachedAutoServerCoords.lat(), this.cachedAutoServerCoords.lon());
        }
        this.ipClassifier = classifier;

        if (this.ipIntelEnabled && this.geoRttEnabled && autoLocate
                && this.cachedAutoServerCoords == null
                && autoServerCoordsRequested.compareAndSet(false, true)) {
            scheduleAutoDetectServerCoordsAsync(classifier);
        }
    }

    private void scheduleAutoDetectServerCoordsAsync(IpIntelClassifier targetClassifier) {
        workerExecutor.execute(() -> {
            IpIntelClassifier.ServerCoords coords = targetClassifier.fetchSelfServerCoordsSync();
            if (coords != null && coords.isValid()) {
                this.cachedAutoServerCoords = coords;
                IpIntelClassifier active = this.ipClassifier;
                if (active != null) {
                    active.setServerCoords(coords.lat(), coords.lon());
                }
                plugin.getLogger().info("[Forensics] Auto-detected server node location: "
                        + IpIntelClassifier.formatLocation(coords.country(), coords.city())
                        + String.format(Locale.ROOT, " (%.2f, %.2f)", coords.lat(), coords.lon()));
            }
        });
    }

    private RdnsCityRules loadRdnsCityRules(String fileName) {
        if (fileName != null && !fileName.isBlank()) {
            Path dataDir = plugin.getDataFolder().toPath().toAbsolutePath().normalize();
            Path customPath = dataDir.resolve(fileName.trim()).normalize();
            if (customPath.startsWith(dataDir) && Files.isRegularFile(customPath)) {
                try {
                    RdnsCityRules loaded = RdnsCityRules.load(customPath);
                    plugin.getLogger().info("[Forensics] Loaded rDNS city rules from " + customPath.getFileName()
                            + " (fullCities=" + loaded.fullCityTokens().size()
                            + ", regionalGroups=" + loaded.scopedShortCodeGroups().size() + ").");
                    return loaded;
                } catch (Throwable ex) {
                    plugin.getLogger().warning("[Forensics] Failed to load custom rDNS city rules '" + fileName
                            + "'; using bundled defaults: " + ex.getMessage());
                }
            }
        }
        return RdnsCityRules.defaultRules();
    }

    private AsnRules loadAsnRules(String fileName) {
        if (fileName != null && !fileName.isBlank()) {
            Path dataDir = plugin.getDataFolder().toPath().toAbsolutePath().normalize();
            Path customPath = dataDir.resolve(fileName.trim()).normalize();
            if (customPath.startsWith(dataDir) && Files.isRegularFile(customPath)) {
                try {
                    AsnRules loaded = AsnRules.load(customPath);
                    plugin.getLogger().info("[Forensics] Loaded ASN rules from " + customPath.getFileName()
                            + " (hosting=" + loaded.hostingVpnAsns().size()
                            + ", mobile=" + loaded.mobileCgnatAsns().size()
                            + ", dynamic=" + loaded.dynamicResidentialAsns().size() + ").");
                    return loaded;
                } catch (Throwable ex) {
                    plugin.getLogger().warning("[Forensics] Failed to load custom ASN rules '" + fileName
                            + "'; using bundled defaults: " + ex.getMessage());
                }
            }
        }
        return AsnRules.defaultRules();
    }

    private static void addCustomHiddenCommands(Set<String> target, List<String> entries) {
        if (entries == null) {
            return;
        }
        for (String raw : entries) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String clean = raw.trim().toLowerCase(Locale.ROOT);
            if (clean.startsWith("/")) {
                clean = clean.substring(1);
            }
            if (!clean.isEmpty()) {
                target.add(clean);
            }
        }
    }

    private static ZoneId parseZoneId(String raw) {
        if (raw == null || raw.isBlank()) {
            return ZoneOffset.UTC;
        }
        try {
            return ZoneId.of(raw.trim());
        } catch (Throwable ex) {
            return ZoneOffset.UTC;
        }
    }

    public void shutdown() {
        if (activityTickerTask != null) {
            activityTickerTask.cancel();
            activityTickerTask = null;
        }
        if (zoomCheckTask != null) {
            zoomCheckTask.cancel();
            zoomCheckTask = null;
        }
        PacketCaptureBridge bridge = this.packetBridge;
        if (bridge != null) {
            bridge.unregister();
            this.packetBridge = null;
        }
        long now = System.currentTimeMillis();
        for (ActiveSession sess : new ArrayList<>(activeSessions.values())) {
            Profile p = profiles.get(sess.uuid);
            if (p != null) {
                store.insertSessionAsync(buildSessionRecord(p, sess, now));
                store.saveProfileAsync(toStoreRow(p));
            }
        }
        activeSessions.clear();
        workerExecutor.shutdownNow();
        store.shutdown();
    }

    // =========================================================================
    // Public API & cross-module contracts
    // =========================================================================

    @Override
    public boolean isShadowMuted(UUID uuid) {
        return uuid != null && shadowMuted.contains(uuid);
    }

    @Override
    public void logShadowMutedChat(Player player, String channelOrCommand, String message) {
        if (player == null) {
            return;
        }
        Profile p = profiles.get(player.getUniqueId());
        String ip = p != null && !p.lastIp.isEmpty() ? p.lastIp : safeIp(AntiRaidManager.extractPlayerIp(player));
        String ch = channelOrCommand != null ? channelOrCommand.trim() : "chat";
        String body;
        if (ch.startsWith("/") && isSensitiveCommand(ch)) {
            body = sanitizeCommandForLog(ch + " " + (message != null ? message : ""));
        } else {
            body = ch + ": " + trimText(message, 200);
        }
        appendForensicsLog("SHADOW_CHAT " + player.getName() + " ip=" + ip + " -> " + body);
    }

    public void appendForensicsLog(String line) {
        store.appendLogAsync(line);
    }

    /**
     * Public hook for resource-pack plugins to notify TraceSentinel right before sending a pack,
     * enabling exact accept/download/apply timing and 1st-join PC cache detection.
     */
    public void onPackSent(UUID uuid, UUID packId, String sha1Hex, long sentAtMs) {
        if (!enabled || !collectResourcePackCache || uuid == null) {
            return;
        }
        ActiveSession sess = activeSessions.get(uuid);
        if (sess != null) {
            sess.expectedPackId = packId;
            sess.expectedPackSha1 = sha1Hex != null ? sha1Hex : "";
            sess.packSentMs = sentAtMs;
            sess.packAcceptAtMs = -1L;
            sess.packDownloadAtMs = -1L;
            sess.packAcceptedRecorded = false;
            sess.packDownloadedRecorded = false;
            sess.packLoadedRecorded = false;
        }
    }

    public int getProfileCount() {
        return profiles.size();
    }

    public Optional<AltCorrelationEngine.ProfileView> getProfileView(UUID uuid) {
        if (uuid == null) {
            return Optional.empty();
        }
        Profile p = profiles.get(uuid);
        return p != null ? Optional.of(buildSingleProfileView(p)) : Optional.empty();
    }

    public Optional<AltCorrelationEngine.ProfileView> getProfileView(String name) {
        Profile p = findProfileByName(name);
        return p != null ? Optional.of(buildSingleProfileView(p)) : Optional.empty();
    }

    public List<AltCorrelationEngine.CorrelationResult> getAltMatches(UUID uuid, int limit) {
        if (uuid == null || !profiles.containsKey(uuid)) {
            return List.of();
        }
        int clamped = Math.max(1, Math.min(50, limit));
        Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
        AltCorrelationEngine.ProfileView target = views.get(uuid);
        if (target == null) {
            return List.of();
        }
        AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());
        return List.copyOf(AltCorrelationEngine.rankMatches(
                target, views.values(), corpus, this::lookupTemporal, this::lookupStaffRelation, clamped
        ));
    }

    public AltCorrelationEngine.ClusterInfo getCluster(UUID uuid) {
        if (uuid == null || !profiles.containsKey(uuid)) {
            return new AltCorrelationEngine.ClusterInfo(Set.of(), 0, false, false, List.of());
        }
        Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
        AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());
        AltCorrelationEngine.ClusterInfo cluster = AltCorrelationEngine.findCluster(
                uuid, views, corpus, this::lookupTemporal, this::lookupStaffRelation
        );
        if (!cluster.members().isEmpty()) {
            cachedClusterSizes.put(uuid, cluster.members().size());
        }
        return cluster;
    }

    public Optional<AltCorrelationEngine.CorrelationResult> compareProfiles(UUID first, UUID second) {
        if (first == null || second == null || first.equals(second)) {
            return Optional.empty();
        }
        if (!profiles.containsKey(first) || !profiles.containsKey(second)) {
            return Optional.empty();
        }
        Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
        AltCorrelationEngine.ProfileView va = views.get(first);
        AltCorrelationEngine.ProfileView vb = views.get(second);
        if (va == null || vb == null) {
            return Optional.empty();
        }
        AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());
        return Optional.of(AltCorrelationEngine.compare(
                va, vb, corpus, lookupTemporal(first, second), lookupStaffRelation(first, second)
        ));
    }

    public Optional<IpIntelClassifier.IpIntelRecord> getIpIntel(String rawIp) {
        String ip = IpIntelClassifier.normalizeIp(rawIp);
        if (ip.isEmpty()) {
            return Optional.empty();
        }
        return Optional.ofNullable(ipIntelCache.get(ip));
    }

    public Optional<Integer> getMouseSensitivity(UUID uuid) {
        if (uuid == null) {
            return Optional.empty();
        }
        Profile p = profiles.get(uuid);
        if (p == null || p.sensModePct < 0) {
            return Optional.empty();
        }
        return Optional.of(p.sensModePct);
    }

    public int getCachedClusterSize(UUID uuid) {
        if (uuid == null) {
            return 0;
        }
        Integer cached = cachedClusterSizes.get(uuid);
        if (cached != null) {
            return cached;
        }
        return profiles.containsKey(uuid) ? 1 : 0;
    }

    public Optional<IpIntelClassifier.NetClass> getPlayerNetClass(UUID uuid) {
        if (uuid == null) {
            return Optional.empty();
        }
        Profile p = profiles.get(uuid);
        if (p == null || p.lastIp.isEmpty()) {
            return Optional.empty();
        }
        IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);
        return intel != null ? Optional.of(intel.netClass()) : Optional.empty();
    }

    public Optional<String> getClientBrand(UUID uuid) {
        if (uuid == null) {
            return Optional.empty();
        }
        Profile p = profiles.get(uuid);
        if (p == null || p.brand.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(p.brand);
    }

    public IpIntelClassifier.GeoRttVerdict getGeoRttVerdict(UUID uuid) {
        if (!geoRttEnabled || uuid == null) {
            return IpIntelClassifier.GeoRttVerdict.UNKNOWN;
        }
        Profile p = profiles.get(uuid);
        IpIntelClassifier classifier = this.ipClassifier;
        if (p == null || classifier == null || p.rttSamples <= 0 || p.rttMinMs <= 0 || p.lastIp.isEmpty()) {
            return IpIntelClassifier.GeoRttVerdict.UNKNOWN;
        }
        if (!p.rttIp.isEmpty() && !p.rttIp.equals(p.lastIp)) {
            return IpIntelClassifier.GeoRttVerdict.UNKNOWN;
        }
        IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);
        if (intel == null || !intel.hasGeoCoords()) {
            return IpIntelClassifier.GeoRttVerdict.UNKNOWN;
        }
        return classifier.evaluateGeoRtt(intel, p.rttMinMs, p.rttMedMs, p.rttJitterMs, p.rttSamples);
    }

    public AltCorrelationEngine.TimezoneEstimate getEstimatedTimezone(UUID uuid) {
        if (uuid == null) {
            return AltCorrelationEngine.TimezoneEstimate.UNKNOWN;
        }
        Profile p = profiles.get(uuid);
        if (p == null) {
            return AltCorrelationEngine.TimezoneEstimate.UNKNOWN;
        }
        int[] copy;
        synchronized (p.activeHours) {
            copy = Arrays.copyOf(p.activeHours, 24);
        }
        return AltCorrelationEngine.estimateTimezone(copy);
    }

    public Optional<String> getHandshakeHash(UUID uuid) {
        if (uuid == null) {
            return Optional.empty();
        }
        Profile p = profiles.get(uuid);
        if (p == null || p.handshakeSeqHash.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(p.handshakeSeqHash);
    }

    public Set<String> getLoginAnomalyFlags(UUID uuid) {
        if (uuid == null) {
            return Set.of();
        }
        Profile p = profiles.get(uuid);
        if (p == null || p.loginBotFlags.isEmpty()) {
            return Set.of();
        }
        return Collections.unmodifiableSet(parseCsvFlags(p.loginBotFlags));
    }

    public int getSubnet20SurgeCount(String ip) {
        if (!surgeEnabled || ip == null || ip.isBlank()) {
            return 0;
        }
        String sub20 = IpIntelClassifier.subnet20(ip);
        return sub20.isEmpty() ? 0 : surgeTracker.getSubnet20Count(sub20, System.currentTimeMillis());
    }

    public int getAsnSurgeCount(String asn) {
        if (!surgeEnabled || asn == null || asn.isBlank()) {
            return 0;
        }
        return surgeTracker.getAsnCount(asn, System.currentTimeMillis());
    }

    public int getPlayerRttMinMs(UUID uuid) {
        Profile p = uuid != null ? profiles.get(uuid) : null;
        return p != null ? p.rttMinMs : -1;
    }

    public int getPlayerRttMedMs(UUID uuid) {
        Profile p = uuid != null ? profiles.get(uuid) : null;
        return p != null ? p.rttMedMs : -1;
    }

    public int getPlayerRttJitterMs(UUID uuid) {
        Profile p = uuid != null ? profiles.get(uuid) : null;
        return p != null ? p.rttJitterMs : -1;
    }

    public Optional<String> getPlayerRdnsCity(UUID uuid) {
        if (uuid == null) {
            return Optional.empty();
        }
        Profile p = profiles.get(uuid);
        if (p == null || p.lastIp.isEmpty()) {
            return Optional.empty();
        }
        IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);
        if (intel == null || intel.rdnsCity().isEmpty() || intel.isSuspicious()) {
            return Optional.empty();
        }
        return Optional.of(intel.rdnsCity());
    }

    public int getPlayerIpRiskScore(UUID uuid) {
        if (uuid == null) {
            return -1;
        }
        Profile p = profiles.get(uuid);
        if (p == null || p.lastIp.isEmpty()) {
            return -1;
        }
        IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);
        return intel != null ? intel.riskScore() : -1;
    }

    public CompletableFuture<Path> exportDossierAsync(UUID uuid, DossierExporter.Format format) {
        if (uuid == null || !profiles.containsKey(uuid)) {
            return CompletableFuture.failedFuture(new IllegalArgumentException("Profile not found for UUID " + uuid));
        }
        DossierExporter.Format fmt = format != null ? format : DossierExporter.Format.MARKDOWN;
        return CompletableFuture.supplyAsync(() -> {
            Profile p = profiles.get(uuid);
            if (p == null) {
                throw new IllegalArgumentException("Profile not found for UUID " + uuid);
            }
            enrichProfileCrossPluginSync(p, p.lastName, p.lastIp);
            Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
            AltCorrelationEngine.ProfileView view = views.get(uuid);
            if (view == null) {
                throw new IllegalArgumentException("Profile snapshot unavailable for UUID " + uuid);
            }
            AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());
            List<AltCorrelationEngine.CorrelationResult> matches = AltCorrelationEngine.rankMatches(
                    view, views.values(), corpus, this::lookupTemporal, this::lookupStaffRelation, 25
            );
            AltCorrelationEngine.ClusterInfo cluster = AltCorrelationEngine.findCluster(
                    uuid, views, corpus, this::lookupTemporal, this::lookupStaffRelation
            );
            if (!cluster.members().isEmpty()) {
                cachedClusterSizes.put(uuid, cluster.members().size());
            }
            List<ForensicsStore.SessionRecord> sessions = store.queryRecentSessionsSync(uuid, 20);
            Map<String, IpIntelClassifier.IpIntelRecord> ipMap = new LinkedHashMap<>();
            for (String knownIp : view.allKnownIps()) {
                IpIntelClassifier.IpIntelRecord rec = ipIntelCache.get(knownIp);
                if (rec != null) {
                    ipMap.put(knownIp, rec);
                }
            }
            IpIntelClassifier.IpIntelRecord lastIntel = ipIntelCache.get(view.lastIp());
            List<String> notes = new ArrayList<>();
            WatchRule rule = findMatchingWatchRule(p);
            if (rule != null) {
                notes.add("Matched watchlist rule: " + rule.key + " (" + rule.action.name() + ") - " + rule.reason);
            }
            IpIntelClassifier.GeoRttVerdict geoRttVerdict = getGeoRttVerdict(uuid);
            DossierExporter.DossierData dossier = new DossierExporter.DossierData(
                    System.currentTimeMillis(),
                    serverName,
                    view,
                    lastIntel,
                    ipMap,
                    matches,
                    cluster,
                    sessions,
                    notes,
                    geoRttVerdict
            );
            Path exportDir = plugin.getDataFolder().toPath().resolve(exportDirectory);
            try {
                Path written = DossierExporter.exportToFile(exportDir, dossier, fmt);
                appendForensicsLog("EXPORT " + p.lastName + " format=" + fmt.name() + " file=" + written.getFileName());
                return written;
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            }
        }, workerExecutor);
    }

    public boolean isPacketEventsActive() {
        PacketCaptureBridge bridge = this.packetBridge;
        return bridge != null && bridge.isActive();
    }

    // =========================================================================
    // Store loading, PacketEvents bridge, VoiceChat probe & tickers
    // =========================================================================

    private void loadFromStore() {
        profiles.clear();
        ipIntelCache.clear();
        watchlist.clear();
        temporalPairs.clear();
        staffLinks.clear();
        cachedClusterSizes.clear();

        ForensicsStore.LoadedSnapshot snap = store.openAndLoad();
        for (ForensicsStore.LoadedProfileRow r : snap.profiles().values()) {
            profiles.put(r.uuid(), fromStoreRow(r));
        }
        ipIntelCache.putAll(snap.ipIntel());
        for (ForensicsStore.LoadedWatchRule wr : snap.watchlist().values()) {
            WatchAction act = WatchAction.parse(wr.action());
            if (act != null) {
                watchlist.put(wr.key(), new WatchRule(wr.key(), act, wr.reason(), wr.addedBy(), wr.addedAt()));
            }
        }
        temporalPairs.putAll(snap.temporalPairs());
        staffLinks.putAll(snap.staffLinks());
        synchronized (recentOrder) {
            recentOrder.clear();
            for (UUID u : snap.recentUuids()) {
                recentOrder.addLast(u);
            }
        }
        rebuildCorpusStatsNow();
    }

    private void installPacketBridge() {
        PacketCaptureBridge bridge = PacketCaptureBridgeFactory.create(plugin, this, () -> enabled);
        bridge.register();
        this.packetBridge = bridge;
    }

    private void startVoiceHook() {
        VoiceHook vh = this.voiceHook;
        if (vh != null) {
            vh.start(uuid -> {
                Profile p = profiles.get(uuid);
                if (p != null) {
                    applyVoiceState(p, vh.query(uuid));
                }
            });
        }
    }

    private void applyVoiceState(Profile p, VoiceHook.VoiceState state) {
        if (p == null || state == null) {
            return;
        }
        p.voiceInstalled = state.installed();
        p.voiceConnected = state.connected();
        p.voiceDisabled = state.disabled();
    }

    private void startBackgroundTickers() {
        this.zoomCheckTask = Bukkit.getScheduler().runTaskTimer(plugin, () -> {
            if (!enabled || activeSessions.isEmpty()) {
                return;
            }
            int tick = zoomTickCounter.incrementAndGet();
            boolean sampleRtt = geoRttEnabled && (tick % 5 == 0);
            long now = sampleRtt ? System.currentTimeMillis() : 0L;
            for (Player p : Bukkit.getOnlinePlayers()) {
                ActiveSession sess = activeSessions.get(p.getUniqueId());
                if (sess == null) {
                    continue;
                }
                if (collectMouseSensitivity) {
                    boolean zooming = p.isInsideVehicle()
                            || (p.isHandRaised() && p.getActiveItem().getType() == Material.SPYGLASS);
                    sess.suppressMouseSampling = zooming;
                }
                if (sampleRtt && (now - sess.joinTs) >= 8_000L) {
                    int ping = p.getPing();
                    Profile prof = profiles.get(sess.uuid);
                    if (prof != null && sess.recordRttSample(ping, prof)) {
                        store.saveProfileAsync(toStoreRow(prof));
                        checkGeoRttMismatchIfReady(p, prof, sess);
                    }
                }
            }
        }, 20L, 20L);

        this.activityTickerTask = Bukkit.getScheduler().runTaskTimerAsynchronously(
                plugin, this::tickActivityAndCoOnline, 200L, 200L
        );
    }

    private void tickActivityAndCoOnline() {
        if (!enabled) {
            return;
        }
        long now = System.currentTimeMillis();

        if (preJoinByChannel.size() > 64) {
            preJoinByChannel.entrySet().removeIf(e -> now - e.getValue().createdAt > 60_000L);
        }
        if (preJoinByUuid.size() > 64) {
            preJoinByUuid.entrySet().removeIf(e -> now - e.getValue().createdAt > 60_000L);
        }
        recentQuits.entrySet().removeIf(e -> now - e.getValue().quitTs() > 300_000L);
        if (pairAlertCooldowns.size() > 512) {
            pairAlertCooldowns.entrySet().removeIf(e -> now - e.getValue() > PAIR_ALERT_COOLDOWN_MS);
        }
        if (ipDeepCheckAttemptedAt.size() > 512) {
            ipDeepCheckAttemptedAt.entrySet().removeIf(e -> now - e.getValue() > 10L * 60_000L);
        }
        surgeTracker.prune(now);

        List<UUID> activeNow = new ArrayList<>();
        int utcHour = ZonedDateTime.ofInstant(Instant.ofEpochMilli(now), ZoneOffset.UTC).getHour();
        long tenMinBucket = now / 600_000L;

        for (ActiveSession sess : activeSessions.values()) {
            if (now - sess.lastActiveInputMs <= 15_000L) {
                activeNow.add(sess.uuid);
                sess.activeSeconds += 10;
                if (sess.lastHourBucket != tenMinBucket) {
                    sess.lastHourBucket = tenMinBucket;
                    Profile p = profiles.get(sess.uuid);
                    if (p != null) {
                        synchronized (p.activeHours) {
                            p.activeHours[utcHour]++;
                        }
                    }
                }
            }
        }

        int n = activeNow.size();
        if (n >= 2 && n <= 160) {
            for (int i = 0; i < n; i++) {
                UUID u1 = activeNow.get(i);
                for (int j = i + 1; j < n; j++) {
                    UUID u2 = activeNow.get(j);
                    String pk = ForensicsStore.pairKey(u1, u2);
                    Long prevTouch = coOnlineLastTouchMs.put(pk, now);
                    boolean newEpisode = (prevTouch == null || (now - prevTouch) > 5L * 60_000L);
                    AltCorrelationEngine.PairTemporalStats updated = temporalPairs.compute(pk, (k, cur) -> {
                        if (cur == null) {
                            return new AltCorrelationEngine.PairTemporalStats(10L, 1, 0, Long.MAX_VALUE, 0);
                        }
                        return new AltCorrelationEngine.PairTemporalStats(
                                cur.activeCoOnlineSec() + 10L,
                                cur.coOnlineEpisodes() + (newEpisode ? 1 : 0),
                                cur.handoffCount(),
                                cur.minHandoffGapMs(),
                                cur.fastHandoffCount()
                        );
                    });
                    if (newEpisode || (updated.activeCoOnlineSec() % 30L == 0L)) {
                        store.saveCoOnlinePairAsync(u1, u2, updated.activeCoOnlineSec(), updated.coOnlineEpisodes(), now);
                    }
                }
            }
        }
    }

    // =========================================================================
    // PacketCaptureHandler callbacks (Netty threads: strictly non-blocking!)
    // =========================================================================

    @Override
    public void onHandshake(Object channel, String ip, String rawAddress, int serverPort, int protocolVersion) {
        if (!enabled || channel == null) {
            return;
        }
        String cleanRaw = sanitizeRawHost(rawAddress);
        PreJoinBuffer buf = getOrCreateChannelBuffer(channel);
        if (ip != null && !ip.isEmpty()) {
            buf.ip = ip;
        }
        buf.rawHostPort = cleanRaw.isEmpty() ? "" : (cleanRaw + ":" + serverPort);
        buf.hostnameNorm = AltCorrelationEngine.normalizeHostnameStripDot(cleanRaw);
        if (protocolVersion > 0) {
            buf.proto = protocolVersion;
        }
    }

    @Override
    public void onLoginStart(Object channel, String username, UUID clientUuid) {
        if (!enabled) {
            return;
        }
        PreJoinBuffer buf = channel != null ? getOrCreateChannelBuffer(channel) : new PreJoinBuffer();
        if (username != null && !username.isBlank()) {
            UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(StandardCharsets.UTF_8));
            if (clientUuid != null) {
                boolean nonZero = clientUuid.getMostSignificantBits() != 0L || clientUuid.getLeastSignificantBits() != 0L;
                if (nonZero && !clientUuid.equals(offlineUuid)) {
                    buf.loginStartUuid = clientUuid.toString();
                }
                // Also index by online client UUID so online-mode servers match cleanly
                putBounded(preJoinByUuid, clientUuid, buf, MAX_PREJOIN_ENTRIES);
            }
            putBounded(preJoinByUuid, offlineUuid, buf, MAX_PREJOIN_ENTRIES);
        }
    }

    @Override
    public void onConfigurationStep(Object channel, UUID uuid, String stepCode) {
        if (!enabled || stepCode == null || stepCode.isEmpty()) {
            return;
        }
        PreJoinBuffer buf = channel != null ? preJoinByChannel.get(channel) : null;
        if (buf == null && uuid != null) {
            buf = preJoinByUuid.get(uuid);
        }
        if (buf == null && channel != null && (uuid == null || !activeSessions.containsKey(uuid))) {
            buf = getOrCreateChannelBuffer(channel);
        }
        if (buf == null) {
            return;
        }
        if (uuid != null) {
            putBoundedIfAbsent(preJoinByUuid, uuid, buf, MAX_PREJOIN_ENTRIES);
        }
        switch (stepCode) {
            case "CI" -> buf.sawClientSettingsInCfg = true;
            case "KP" -> buf.sawKnownPacks = true;
            case "BR" -> buf.sawBrandInCfg = true;
            case "RG" -> buf.sawRegisterInCfg = true;
            default -> {
            }
        }
        buf.recordCfgStep(stepCode);
    }

    @Override
    public void onClientPluginMessage(Object channel, UUID uuid, String pluginChannel, byte[] data) {
        if (!enabled || pluginChannel == null || data == null || data.length == 0) {
            return;
        }
        String chLow = pluginChannel.toLowerCase(Locale.ROOT);
        boolean isBrand = "minecraft:brand".equals(chLow) || "mc|brand".equals(chLow);
        boolean isRegister = "minecraft:register".equals(chLow) || "register".equals(chLow);
        if (!isBrand && !isRegister) {
            return;
        }

        PreJoinBuffer buf = channel != null ? preJoinByChannel.get(channel) : null;
        if (buf == null && uuid != null) {
            buf = preJoinByUuid.get(uuid);
        }
        if (buf == null && channel != null && (uuid == null || !activeSessions.containsKey(uuid))) {
            buf = getOrCreateChannelBuffer(channel);
        }
        if (buf != null && uuid != null) {
            putBoundedIfAbsent(preJoinByUuid, uuid, buf, MAX_PREJOIN_ENTRIES);
        }

        ActiveSession active = uuid != null ? activeSessions.get(uuid) : null;
        Profile profile = uuid != null ? profiles.get(uuid) : null;

        if (isBrand) {
            String decoded = decodeMcString(data);
            if (decoded.length() > 64) {
                decoded = decoded.substring(0, 64);
            }
            if (!decoded.isEmpty()) {
                if (buf != null) {
                    buf.brand = decoded;
                }
                if (profile != null && !decoded.equals(profile.brand)) {
                    if (active != null) {
                        long now = System.currentTimeMillis();
                        if (active.playBrandChanges >= MAX_PLAY_BRAND_CHANGES
                                || (active.lastBrandChangeMs > 0L && (now - active.lastBrandChangeMs) < BRAND_CHANGE_COOLDOWN_MS)) {
                            return;
                        }
                        active.playBrandChanges++;
                        active.lastBrandChangeMs = now;
                    }
                    profile.brand = decoded;
                    recomputeBrandSpoofAndHash(profile, active != null ? active.trueC2sChannels : null);
                    appendForensicsLog("BRAND " + profile.lastName + " ip=" + profile.lastIp + " brand=" + decoded);
                    store.saveProfileAsync(toStoreRow(profile));
                }
            }
            return;
        }

        // RT-3 flood protection for Play-phase minecraft:register
        if (active != null) {
            int chSize;
            synchronized (active.trueC2sChannels) {
                chSize = active.trueC2sChannels.size();
            }
            if (chSize >= AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE
                    || active.playRegisterPackets.incrementAndGet() > MAX_PLAY_REGISTER_PACKETS) {
                return;
            }
        }

        int maxBytes = Math.min(data.length, 32_768);
        String raw = new String(data, 0, maxBytes, StandardCharsets.UTF_8);
        List<String> parsed = new ArrayList<>();
        for (String part : raw.split("\0")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (trimmed.length() > AltCorrelationEngine.MAX_CHANNEL_NAME_LEN) {
                trimmed = trimmed.substring(0, AltCorrelationEngine.MAX_CHANNEL_NAME_LEN);
            }
            parsed.add(trimmed);
            if (parsed.size() >= AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE) {
                break;
            }
        }
        if (parsed.isEmpty()) {
            return;
        }
        if (buf != null) {
            addAllCapped(buf.trueC2sChannels, parsed, AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE);
        }
        if (active != null) {
            addAllCapped(active.trueC2sChannels, parsed, AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE);
        }
        if (profile != null) {
            Set<String> cleanNs = AltCorrelationEngine.extractCleanModNamespaces(parsed);
            boolean changed = addAllCapped(profile.sessionMods, cleanNs, AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE);
            if (addAllCapped(profile.lifetimeMods, cleanNs, AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE)) {
                changed = true;
            }
            recomputeBrandSpoofAndHash(profile, active != null ? active.trueC2sChannels : parsed);
            if (changed) {
                markCorpusDirty();
                store.saveProfileAsync(toStoreRow(profile));
            }
        }
    }

    @Override
    public void onPlayerRotation(UUID uuid, float pitch) {
        if (!enabled || uuid == null) {
            return;
        }
        ActiveSession sess = activeSessions.get(uuid);
        if (sess == null) {
            return;
        }
        long now = System.currentTimeMillis();
        sess.lastActiveInputMs = now;
        if (!collectMouseSensitivity || sess.sensSampler.isStabilized()) {
            return;
        }
        MouseSensitivityAnalyzer.Estimate est = sess.sensSampler.recordPitch(pitch, now, sess.suppressMouseSampling);
        if (est != null && est.valid()) {
            Profile p = profiles.get(uuid);
            if (p == null) {
                return;
            }
            int[] newHist = MouseSensitivityAnalyzer.appendHistory(p.sensHistory, est.pct(), 12);
            int stableMode = MouseSensitivityAnalyzer.resolveStableMode(p.sensHistory, est.pct(), est.confidence(), p.sensModePct);
            p.sensHistory = newHist;
            p.sensModePct = stableMode;
            p.sensRaw = est.rawPct();
            p.sensConf = est.confidence();
            p.sensSamples = est.sampleCount();
            p.fingerprintHash = computeFingerprintHash(p);
            markCorpusDirty();
            store.saveProfileAsync(toStoreRow(p));
            appendForensicsLog("MOUSE_SENS " + p.lastName
                    + " mode=" + stableMode + "% raw=" + est.rawPct()
                    + "% conf=" + est.confidence() + " n=" + est.sampleCount());

            if (est.sampleCount() >= MouseSensitivityAnalyzer.STABLE_SAMPLES && plugin.isEnabled()) {
                scheduleAsyncCorrelationEvaluation(uuid);
            }
        }
    }

    @Override
    public void onServerTeleport(UUID uuid) {
        if (uuid == null) {
            return;
        }
        ActiveSession sess = activeSessions.get(uuid);
        if (sess != null) {
            sess.sensSampler.markTeleport(System.currentTimeMillis());
        }
    }

    private PreJoinBuffer getOrCreateChannelBuffer(Object channel) {
        PreJoinBuffer existing = preJoinByChannel.get(channel);
        if (existing != null) {
            return existing;
        }
        PreJoinBuffer created = new PreJoinBuffer();
        putBounded(preJoinByChannel, channel, created, MAX_PREJOIN_ENTRIES);
        return created;
    }

    // =========================================================================
    // Bukkit / Paper event listeners
    // =========================================================================

    @EventHandler(priority = EventPriority.MONITOR)
    public void onAsyncPreLogin(AsyncPlayerPreLoginEvent event) {
        if (!enabled || event.getLoginResult() != AsyncPlayerPreLoginEvent.Result.ALLOWED) {
            return;
        }
        UUID uuid = event.getUniqueId();
        InetAddress addr = event.getAddress();
        String ip = addr != null ? IpIntelClassifier.normalizeIp(addr.getHostAddress()) : "";
        putBounded(preLogins, uuid, new PreLoginInfo(ip, event.getName(), System.currentTimeMillis()), MAX_PREJOIN_ENTRIES);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPlayerJoin(PlayerJoinEvent event) {
        if (!enabled) {
            return;
        }
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();

        if (flaggedBotChecker.test(uuid)) {
            return;
        }

        long now = System.currentTimeMillis();
        PreLoginInfo preLogin = preLogins.remove(uuid);
        PreJoinBuffer preBuf = preJoinByUuid.remove(uuid);
        if (preBuf == null) {
            UUID offlineKey = UUID.nameUUIDFromBytes(("OfflinePlayer:" + player.getName()).getBytes(StandardCharsets.UTF_8));
            preBuf = preJoinByUuid.remove(offlineKey);
        }
        if (preBuf != null) {
            final PreJoinBuffer bufRef = preBuf;
            preJoinByChannel.values().removeIf(v -> v == bufRef);
            preJoinByUuid.values().removeIf(v -> v == bufRef);
        }

        String ip;
        if (preLogin != null && !preLogin.ip().isEmpty()) {
            ip = preLogin.ip();
        } else if (preBuf != null && !preBuf.ip.isEmpty()) {
            ip = preBuf.ip;
        } else {
            ip = safeIp(AntiRaidManager.extractPlayerIp(player));
        }

        boolean hadProfileBefore = profiles.containsKey(uuid);
        boolean bukkitPlayedBefore = player.hasPlayedBefore();

        Profile p = profiles.computeIfAbsent(uuid, Profile::new);
        if (p.firstSeen <= 0L) {
            p.firstSeen = now;
        }
        p.lastSeen = now;
        p.joins++;
        p.lastName = player.getName();
        synchronized (p.names) {
            if (p.names.size() < 20) {
                p.names.add(player.getName());
            }
        }
        if (!ip.isEmpty()) {
            p.lastIp = ip;
            p.ips.compute(ip, (k, prev) -> prev == null
                    ? new AltCorrelationEngine.IpUsage(now, now, 1)
                    : new AltCorrelationEngine.IpUsage(Math.min(prev.firstSeen(), now), now, prev.hits() + 1));
            AltCorrelationEngine.IpUsage curUsage = p.ips.get(ip);
            if (curUsage != null) {
                store.saveProfileIpAsync(uuid, ip, curUsage.firstSeen(), curUsage.lastSeen(), curUsage.hits());
            }
        }

        synchronized (p.sessionMods) {
            p.sessionMods.clear();
        }
        boolean isFreshAccount = !hadProfileBefore && p.joins == 1 && !bukkitPlayedBefore;
        ActiveSession sess = new ActiveSession(uuid, now, ip, isFreshAccount);

        if (preBuf != null) {
            sess.hasPreJoinBuf = true;
            sess.sawKnownPacks = preBuf.sawKnownPacks;
            if (!preBuf.rawHostPort.isEmpty()) {
                p.hostnameRaw = preBuf.rawHostPort;
                p.hostnameNorm = preBuf.hostnameNorm;
            }
            if (preBuf.proto > 0) {
                p.proto = preBuf.proto;
            }
            if (!preBuf.loginStartUuid.isEmpty()) {
                p.loginStartUuid = preBuf.loginStartUuid;
            }
            if (!preBuf.brand.isEmpty()) {
                p.brand = preBuf.brand;
            }
            String hsSeq = preBuf.buildHandshakeSeq();
            if (!hsSeq.isEmpty()) {
                p.handshakeSeq = hsSeq;
                p.handshakeSeqHash = shortSha256Hex(hsSeq, 8);
            }
            List<String> c2sCopy;
            synchronized (preBuf.trueC2sChannels) {
                c2sCopy = new ArrayList<>(preBuf.trueC2sChannels);
            }
            addAllCapped(sess.trueC2sChannels, c2sCopy, AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE);
            Set<String> cleanMods = AltCorrelationEngine.extractCleanModNamespaces(c2sCopy);
            addAllCapped(p.sessionMods, cleanMods, AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE);
            addAllCapped(p.lifetimeMods, cleanMods, AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE);
            recomputeBrandSpoofAndHash(p, c2sCopy);
        }

        if (surgeEnabled && !ip.isEmpty() && p.joins <= 2) {
            recordSubnetSurge(ip, uuid, now, p);
        }

        activeSessions.put(uuid, sess);
        alertedWatchThisSession.remove(uuid);
        vpnAlertedThisSession.remove(uuid);
        spoofAlertedThisSession.remove(uuid);
        packAlertedThisSession.remove(uuid);
        shadowMuted.remove(uuid);

        synchronized (recentOrder) {
            recentOrder.remove(uuid);
            recentOrder.addFirst(uuid);
            while (recentOrder.size() > 30) {
                recentOrder.removeLast();
            }
        }

        captureClientOptionsSnapshot(player, p);
        checkWatchlistImmediate(player, p);
        detectQuickHandoffOnJoin(p, sess, now);
        markCorpusDirty();

        if (!ip.isEmpty() && ipIntelEnabled) {
            resolveIpIntelAsync(uuid, ip, p);
        }
        enrichCrossPluginDataAsync(uuid, p.lastName, ip);

        Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (!player.isOnline()) {
                return;
            }
            captureClientOptionsSnapshot(player, p);
            probeVoiceChatForOnline(uuid, p);
            updateLoginBotFlags(player, p, sess);
            evaluateImmediateChecksAfterJoin(player, p);
            store.saveProfileAsync(toStoreRow(p));
            appendForensicsLog("JOIN " + p.lastName
                    + " ip=" + p.lastIp
                    + " host=" + p.hostnameRaw
                    + " brand=" + p.brand
                    + (p.brandSpoofed ? " [spoof]" : "")
                    + " proto=" + p.proto
                    + " hs=" + (p.handshakeSeq.isEmpty() ? "-" : p.handshakeSeq)
                    + (p.loginBotFlags.isEmpty() ? "" : " botFlags=" + p.loginBotFlags)
                    + " loc=" + p.locale
                    + " vd=" + p.viewDistance
                    + " skin=0x" + Integer.toHexString(Math.max(0, p.skinParts))
                    + " vc=" + (p.voiceInstalled ? (p.voiceConnected ? "conn" : "inst") : "no")
                    + " mods=" + snapshotSet(p.sessionMods));
            scheduleAsyncCorrelationEvaluation(uuid);
        }, 40L);

        Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (!player.isOnline()) {
                return;
            }
            captureClientOptionsSnapshot(player, p);
            probeVoiceChatForOnline(uuid, p);
            store.saveProfileAsync(toStoreRow(p));
        }, 120L);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onClientOptionsChange(PlayerClientOptionsChangeEvent event) {
        if (!enabled) {
            return;
        }
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        Profile p = profiles.get(uuid);
        if (p == null) {
            return;
        }
        String prevLocale = p.locale;
        int prevVd = p.viewDistance;
        int prevSkin = p.skinParts;
        String prevHand = p.mainHand;
        String prevPart = p.particleVisibility;
        String prevChat = p.chatVisibility;
        boolean prevColors = p.chatColors;
        boolean prevFilter = p.textFiltering;
        boolean prevListing = p.allowsListing;

        captureClientOptionsSnapshot(player, p);
        boolean changed = !prevLocale.equals(p.locale)
                || prevVd != p.viewDistance
                || prevSkin != p.skinParts
                || !prevHand.equals(p.mainHand)
                || !prevPart.equals(p.particleVisibility)
                || !prevChat.equals(p.chatVisibility)
                || prevColors != p.chatColors
                || prevFilter != p.textFiltering
                || prevListing != p.allowsListing;
        if (!changed) {
            return;
        }
        ActiveSession sess = activeSessions.get(uuid);
        long now = System.currentTimeMillis();
        if (sess != null) {
            if (sess.lastOptionsSaveMs > 0L && (now - sess.lastOptionsSaveMs) < OPTIONS_SAVE_THROTTLE_MS) {
                return;
            }
            sess.lastOptionsSaveMs = now;
        }
        markCorpusDirty();
        store.saveProfileAsync(toStoreRow(p));
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onTeleport(PlayerTeleportEvent event) {
        ActiveSession sess = activeSessions.get(event.getPlayer().getUniqueId());
        if (sess != null) {
            sess.sensSampler.markTeleport(System.currentTimeMillis());
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onWorldChange(PlayerChangedWorldEvent event) {
        ActiveSession sess = activeSessions.get(event.getPlayer().getUniqueId());
        if (sess != null) {
            sess.sensSampler.markTeleport(System.currentTimeMillis());
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onAsyncChatHeartbeat(AsyncChatEvent event) {
        ActiveSession sess = activeSessions.get(event.getPlayer().getUniqueId());
        if (sess != null) {
            sess.lastActiveInputMs = System.currentTimeMillis();
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onResourcePackStatus(PlayerResourcePackStatusEvent event) {
        if (!enabled || !collectResourcePackCache) {
            return;
        }
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        Profile p = profiles.get(uuid);
        ActiveSession sess = activeSessions.get(uuid);
        if (p == null || sess == null) {
            return;
        }
        if (sess.expectedPackId != null && !sess.expectedPackId.equals(event.getID())) {
            return;
        }
        long now = System.currentTimeMillis();
        switch (event.getStatus()) {
            case ACCEPTED -> {
                if (sess.packAcceptedRecorded) {
                    return;
                }
                sess.packAcceptedRecorded = true;
                long base = sess.packSentMs > 0L ? sess.packSentMs : sess.joinTs;
                p.packAcceptMs = Math.max(0L, now - base);
                sess.packAcceptAtMs = now;
            }
            case DOWNLOADED -> {
                if (sess.packDownloadedRecorded) {
                    return;
                }
                sess.packDownloadedRecorded = true;
                long base = sess.packAcceptAtMs > 0L ? sess.packAcceptAtMs
                        : (sess.packSentMs > 0L ? sess.packSentMs : sess.joinTs);
                long dl = Math.max(0L, now - base);
                p.packDownloadMs = dl;
                sess.packDownloadAtMs = now;
                sess.sessionPackDlMs = dl;

                if (p.firstPackDlMs < 0L && isGenuinelyNewAccountForPackCache(p, sess, now)) {
                    p.firstPackDlMs = dl;
                    p.firstPackSha1 = sess.expectedPackSha1;
                    IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);
                    boolean isHosting = intel != null && intel.isSuspicious();
                    if (dl <= 120L) {
                        p.firstPackCachedTier = "STRONG";
                        appendForensicsLog("FIRST_JOIN_PACK_CACHE " + p.lastName + " ip=" + p.lastIp
                                + " dlMs=" + dl + " tier=STRONG");
                    } else if (dl <= 260L && !isHosting) {
                        p.firstPackCachedTier = "LIKELY";
                        appendForensicsLog("FIRST_JOIN_PACK_CACHE " + p.lastName + " ip=" + p.lastIp
                                + " dlMs=" + dl + " tier=LIKELY");
                    } else {
                        p.firstPackCachedTier = "COLD";
                    }
                    store.saveProfileAsync(toStoreRow(p));
                    if ("STRONG".equals(p.firstPackCachedTier) || "LIKELY".equals(p.firstPackCachedTier)) {
                        scheduleAsyncCorrelationEvaluation(uuid);
                    }
                }
            }
            case SUCCESSFULLY_LOADED -> {
                if (sess.packLoadedRecorded) {
                    return;
                }
                sess.packLoadedRecorded = true;
                long sentBase = sess.packSentMs > 0L ? sess.packSentMs : sess.joinTs;
                long total = Math.max(0L, now - sentBase);
                long apply = sess.packDownloadAtMs > 0L ? Math.max(0L, now - sess.packDownloadAtMs) : -1L;
                p.packApplyMs = apply;
                p.lastPackLoadMs = total;
                if (p.minPackLoadMs < 0L || total < p.minPackLoadMs) {
                    p.minPackLoadMs = total;
                }
                appendForensicsLog("PACK_LOADED " + p.lastName
                        + " totalMs=" + total + " accMs=" + p.packAcceptMs
                        + " dlMs=" + p.packDownloadMs + " applyMs=" + apply);
                store.saveProfileAsync(toStoreRow(p));

                if (packAnomalyEnabled && apply >= 0L) {
                    if (apply < packFakeApplyMs) {
                        addLoginBotFlag(p, "PACK_FAKE_APPLY");
                        store.saveProfileAsync(toStoreRow(p));
                        appendForensicsLog("ALERT PACK_FAKE_APPLY " + p.lastName
                                + " ip=" + p.lastIp + " applyMs=" + apply + " dlMs=" + p.packDownloadMs);
                        if (!player.isOp() && packAlertedThisSession.add(uuid)) {
                            plugin.getLogger().warning("[Forensics] Instant resource-pack apply ("
                                    + apply + " ms) for " + p.lastName);
                            String title = lang.format("trace.alert.pack-fake-apply", "threshold", packFakeApplyMs);
                            String detail = lang.format("trace.alert.pack-fake-apply-detail",
                                    "apply", apply, "dl", p.packDownloadMs);
                            sendStaffAlert(title, p, detail, null);
                            dispatchWebhook(
                                    DiscordWebhookNotifier.AlertType.BOT_HANDSHAKE,
                                    title,
                                    p.lastName + " reported impossible resource-pack apply latency.",
                                    Map.of(
                                            "Server", serverName,
                                            "Player", p.lastName,
                                            "IP", p.lastIp,
                                            "Apply", apply + " ms",
                                            "Download", p.packDownloadMs + " ms",
                                            "Flags", p.loginBotFlags
                                    ),
                                    0xE74C3C
                            );
                        }
                    } else if (apply < packFastApplyMs) {
                        addLoginBotFlag(p, "PACK_FAST_APPLY");
                        store.saveProfileAsync(toStoreRow(p));
                        appendForensicsLog("PACK_FAST_APPLY " + p.lastName
                                + " ip=" + p.lastIp + " applyMs=" + apply + " dlMs=" + p.packDownloadMs);
                    }
                }
            }
            default -> {
            }
        }
    }

    private static boolean isGenuinelyNewAccountForPackCache(Profile p, ActiveSession sess, long now) {
        if (p.joins > 1) {
            return false;
        }
        if (p.accountCreatedAt > 0L) {
            return (now - p.accountCreatedAt) <= 24L * 3_600_000L;
        }
        return sess.isFreshAccount;
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onCommandSend(PlayerCommandSendEvent event) {
        if (!stealthOpOnlyForensics || event.getPlayer().isOp()) {
            return;
        }
        Set<String> hidden = this.hiddenCommands;
        event.getCommands().removeIf(cmd -> hidden.contains(cmd.toLowerCase(Locale.ROOT)));
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onOpOnlyCommandGate(PlayerCommandPreprocessEvent event) {
        if (!stealthOpOnlyForensics) {
            return;
        }
        Player player = event.getPlayer();
        if (player.isOp()) {
            return;
        }
        String raw = event.getMessage();
        if (raw == null || raw.length() < 2 || raw.charAt(0) != '/') {
            return;
        }
        int sp = raw.indexOf(' ');
        String label = (sp > 0 ? raw.substring(1, sp) : raw.substring(1)).toLowerCase(Locale.ROOT);
        if (!hiddenCommands.contains(label)) {
            return;
        }
        event.setCancelled(true);
        player.sendMessage(Component.text(lang.raw("stealth.unknown-command"), ChatUi.SAND));
        Profile p = profiles.get(player.getUniqueId());
        String ip = p != null && !p.lastIp.isEmpty() ? p.lastIp : AntiRaidManager.extractPlayerIp(player);
        appendForensicsLog("PROBED_OP_CMD " + player.getName() + " ip=" + (ip != null && !ip.isEmpty() ? ip : "?") + " -> /" + label);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onCommandPreprocess(PlayerCommandPreprocessEvent event) {
        if (!enabled) {
            return;
        }
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        ActiveSession sess = activeSessions.get(uuid);
        if (sess != null) {
            sess.lastActiveInputMs = System.currentTimeMillis();
        }
        Profile p = profiles.get(uuid);
        boolean watched = shadowMuted.contains(uuid) || (p != null && (isWatchedProfile(p) || p.joins <= 3));
        if (!watched) {
            return;
        }
        String sanitized = sanitizeCommandForLog(event.getMessage());
        appendForensicsLog("CMD " + player.getName() + " ip=" + (p != null ? p.lastIp : "?") + " -> " + sanitized);
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPlayerQuit(PlayerQuitEvent event) {
        UUID uuid = event.getPlayer().getUniqueId();
        long now = System.currentTimeMillis();
        ActiveSession sess = activeSessions.remove(uuid);
        Profile p = profiles.get(uuid);
        if (p != null) {
            p.lastSeen = now;
            if (sess != null) {
                store.insertSessionAsync(buildSessionRecord(p, sess, now));
                putBounded(recentQuits, uuid, new RecentQuit(
                        uuid, p.lastName, sess.ip, now,
                        snapshotSet(p.sessionMods), p.sensModePct, p.hostnameRaw
                ), MAX_RECENT_QUITS);
            }
            store.saveProfileAsync(toStoreRow(p));
        }
        preLogins.remove(uuid);
        preJoinByUuid.remove(uuid);
        shadowMuted.remove(uuid);
        alertedWatchThisSession.remove(uuid);
        vpnAlertedThisSession.remove(uuid);
        spoofAlertedThisSession.remove(uuid);
        packAlertedThisSession.remove(uuid);
    }

    private void detectQuickHandoffOnJoin(Profile joining, ActiveSession sess, long now) {
        if (joining == null || recentQuits.isEmpty()) {
            return;
        }
        Set<String> joinMods = snapshotSet(joining.sessionMods);
        if (joinMods.isEmpty()) {
            joinMods = snapshotSet(joining.lifetimeMods);
        }
        String joinSub24 = IpIntelClassifier.subnet24(sess.ip);

        for (RecentQuit rq : recentQuits.values()) {
            if (rq.uuid().equals(joining.uuid)) {
                continue;
            }
            long gap = now - rq.quitTs();
            if (gap <= 0L || gap > HANDOFF_WINDOW_MS) {
                continue;
            }
            if (Bukkit.getPlayer(rq.uuid()) != null) {
                continue;
            }

            boolean sameIp = !sess.ip.isEmpty() && sess.ip.equals(rq.ip());
            boolean sameSub = !joinSub24.isEmpty() && joinSub24.equals(IpIntelClassifier.subnet24(rq.ip()));
            boolean sharedCustomMod = sharesAnyElement(joinMods, rq.mods());
            boolean sameRareSens = joining.sensModePct >= 0 && rq.sensPct() >= 0
                    && !MouseSensitivityAnalyzer.isDefaultSensitivity(joining.sensModePct)
                    && Math.abs(joining.sensModePct - rq.sensPct()) <= 1;

            if (!sameIp && !sameSub && !sharedCustomMod && !sameRareSens) {
                continue;
            }
            String pk = ForensicsStore.pairKey(joining.uuid, rq.uuid());
            AltCorrelationEngine.PairTemporalStats updated = temporalPairs.compute(pk, (k, cur) -> {
                boolean isFast = gap <= 60_000L;
                if (cur == null) {
                    return new AltCorrelationEngine.PairTemporalStats(0L, 0, 1, gap, isFast ? 1 : 0);
                }
                return new AltCorrelationEngine.PairTemporalStats(
                        cur.activeCoOnlineSec(),
                        cur.coOnlineEpisodes(),
                        cur.handoffCount() + 1,
                        Math.min(cur.minHandoffGapMs(), gap),
                        cur.fastHandoffCount() + (isFast ? 1 : 0)
                );
            });
            store.saveHandoffPairAsync(joining.uuid, rq.uuid(),
                    updated.handoffCount(), updated.fastHandoffCount(), updated.minHandoffGapMs(), now);
            appendForensicsLog("HANDOFF " + rq.name() + " -> " + joining.lastName
                    + " gapSec=" + (gap / 1000L) + " sameIp=" + sameIp + " sharedMod=" + sharedCustomMod);
        }
    }

    // =========================================================================
    // Client options snapshot, VoiceChat probe, IP intel & cross-plugin hooks
    // =========================================================================

    private void captureClientOptionsSnapshot(Player player, Profile p) {
        try {
            if (p.brand.isEmpty()) {
                String b = player.getClientBrandName();
                if (b != null && !b.isBlank()) {
                    p.brand = b.trim();
                }
            }
        } catch (Throwable ignored) {
        }
        // NEVER read Bukkit's server-populated listening plugin channels; rely on true C2S PacketEvents channels only
        try {
            int proto = resolveProtocolVersion(player);
            if (proto > 0) {
                p.proto = proto;
            }
        } catch (Throwable ignored) {
        }
        try {
            p.locale = player.locale().toString();
        } catch (Throwable ignored) {
        }
        try {
            p.viewDistance = player.getClientViewDistance();
        } catch (Throwable ignored) {
        }
        try {
            SkinParts sp = player.getClientOption(ClientOption.SKIN_PARTS);
            if (sp != null) {
                p.skinParts = encodeSkinParts(sp);
            }
        } catch (Throwable ignored) {
        }
        try {
            MainHand hand = player.getClientOption(ClientOption.MAIN_HAND);
            if (hand != null) {
                p.mainHand = hand.name();
            }
        } catch (Throwable ignored) {
        }
        if (PARTICLE_VISIBILITY_OPTION != null) {
            try {
                Object pv = player.getClientOption(PARTICLE_VISIBILITY_OPTION);
                if (pv != null) {
                    p.particleVisibility = pv.toString();
                }
            } catch (Throwable ignored) {
            }
        }
        try {
            ClientOption.ChatVisibility cv = player.getClientOption(ClientOption.CHAT_VISIBILITY);
            if (cv != null) {
                p.chatVisibility = cv.name();
            }
        } catch (Throwable ignored) {
        }
        try {
            Boolean colors = player.getClientOption(ClientOption.CHAT_COLORS_ENABLED);
            if (colors != null) {
                p.chatColors = colors;
            }
            Boolean tf = player.getClientOption(ClientOption.TEXT_FILTERING_ENABLED);
            if (tf != null) {
                p.textFiltering = tf;
            }
            Boolean al = player.getClientOption(ClientOption.ALLOW_SERVER_LISTINGS);
            if (al != null) {
                p.allowsListing = al;
            }
        } catch (Throwable ignored) {
        }
        p.lastSeen = System.currentTimeMillis();
        p.fingerprintHash = computeFingerprintHash(p);
    }

    private int resolveProtocolVersion(Player player) {
        PacketCaptureBridge bridge = this.packetBridge;
        if (bridge != null && bridge.isActive()) {
            int peProto = bridge.getClientProtocolVersion(player);
            if (peProto > 0) {
                return peProto;
            }
        }
        try {
            return player.getProtocolVersion();
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private void probeVoiceChatForOnline(UUID uuid, Profile p) {
        VoiceHook vh = this.voiceHook;
        if (vh == null || p == null) {
            return;
        }
        applyVoiceState(p, vh.query(uuid));
    }

    private void resolveIpIntelAsync(UUID uuid, String rawIp, Profile profile) {
        String ip = IpIntelClassifier.normalizeIp(rawIp);
        if (ip.isEmpty() || !IpIntelClassifier.isPublicRoutableIp(ip)) {
            return;
        }
        long now = System.currentTimeMillis();
        IpIntelClassifier.IpIntelRecord cached = ipIntelCache.get(ip);
        if (cached != null && (now - cached.fetchedAt()) < ipIntelTtlMs) {
            onIpIntelReady(uuid, ip, profile, cached, false);
            return;
        }
        Long failedAt = ipIntelFailedAt.get(ip);
        if (failedAt != null && (now - failedAt) < ipIntelFailTtlMs) {
            return;
        }
        if (!ipIntelInFlight.add(ip)) {
            return;
        }
        IpIntelClassifier classifier = this.ipClassifier;
        workerExecutor.execute(() -> {
            try {
                IpIntelClassifier.IpIntelRecord intel = classifier.fetchSync(ip);
                if (intel != null) {
                    ipIntelCache.put(ip, intel);
                    ipIntelFailedAt.remove(ip);
                    store.saveIpIntelAsync(intel);
                    markCorpusDirty();
                    if (plugin.isEnabled()) {
                        Bukkit.getScheduler().runTask(plugin, () -> onIpIntelReady(uuid, ip, profile, intel, true));
                    }
                } else {
                    ipIntelFailedAt.put(ip, System.currentTimeMillis());
                }
            } finally {
                ipIntelInFlight.remove(ip);
            }
        });
    }

    private void onIpIntelReady(UUID uuid, String ip, Profile p, IpIntelClassifier.IpIntelRecord intel, boolean freshLog) {
        if (p == null || intel == null) {
            return;
        }
        if (freshLog) {
            appendForensicsLog("IP_INTEL " + p.lastName + " ip=" + ip
                    + " loc=" + intel.formatLocationRich()
                    + " asn=" + intel.asn()
                    + " org=" + intel.org()
                    + " class=" + intel.netClass().name()
                    + (intel.riskScore() >= 0 ? " risk=" + intel.riskScore() : "")
                    + (!intel.proxyType().isEmpty() ? " ptype=" + intel.proxyType() : "")
                    + " rdns=" + (intel.rdns().isEmpty() ? "-" : intel.rdns()));
        }
        if (surgeEnabled && p.joins <= 2 && !intel.asn().isEmpty()) {
            recordAsnSurge(intel.asn(), uuid, System.currentTimeMillis(), p);
        }
        Player player = Bukkit.getPlayer(uuid);
        if (player == null || !player.isOnline()) {
            return;
        }
        ActiveSession sess = activeSessions.get(uuid);
        if (sess != null) {
            checkGeoRttMismatchIfReady(player, p, sess);
        }
        if (player.isOp()) {
            return;
        }

        WatchRule matched = findMatchingWatchRule(p);
        if (matched != null) {
            executeWatchAction(player, p, matched);
        }
        if (alertVpnNewPlayers && intel.isSuspicious() && p.joins <= 3 && vpnAlertedThisSession.add(uuid)) {
            String netDisplay = lang.raw(intel.netClass().i18nKey());
            String pTypeTag = !intel.proxyType().isEmpty() ? (" [" + intel.proxyType() + "]") : "";
            String riskTag = intel.riskScore() >= 0 ? lang.format("trace.profile.risk-tag", "risk", intel.riskScore()) : "";
            String reason = netDisplay + pTypeTag
                    + " · " + intel.formatLocationRich()
                    + (intel.asn().isEmpty() ? "" : " · " + intel.asn())
                    + riskTag;
            appendForensicsLog("ALERT VPN_VPS_JOIN " + p.lastName + " ip=" + ip + " -> " + reason);
            String title = lang.format("trace.alert.vpn-join", "net", netDisplay);
            sendStaffAlert(title, p, reason, null);
            dispatchWebhook(
                    DiscordWebhookNotifier.AlertType.VPN_JOIN,
                    title,
                    p.lastName + " joined from a VPN/proxy/hosting network.",
                    Map.of(
                            "Server", serverName,
                            "Player", p.lastName,
                            "IP", ip,
                            "Network", reason,
                            "Provider", IpIntelClassifier.formatProvider(intel.asn(), intel.org())
                    ),
                    0x3498DB
            );
        }
    }

    private void enrichCrossPluginDataAsync(UUID uuid, String name, String ip) {
        Profile p = profiles.get(uuid);
        if (p == null) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - p.crossEnrichedAt < CROSS_ENRICH_TTL_MS) {
            return;
        }
        p.crossEnrichedAt = now;
        workerExecutor.execute(() -> enrichProfileCrossPluginSync(p, name, ip));
    }

    private void enrichProfileCrossPluginSync(Profile p, String name, String ip) {
        if (p == null) {
            return;
        }
        AuthHook ah = this.authHook;
        if (ah != null) {
            try {
                AuthHook.AccountInfo info = ah.queryAccount(name, p.uuid);
                if (info != null) {
                    if (info.createdAtMs() > 0L) {
                        p.accountCreatedAt = info.createdAtMs();
                    }
                    if (!info.lastIp().isEmpty()) {
                        p.authLastIp = info.lastIp();
                    }
                    if (!info.discordId().isEmpty()) {
                        p.linkedDiscordId = info.discordId();
                    }
                    if (!info.email().isEmpty()) {
                        p.linkedEmail = info.email();
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        PunishmentHook ph = this.punishmentHook;
        if (ph != null) {
            try {
                PunishmentHook.BanStatus status = ph.query(p.uuid, name, ip);
                if (status != null) {
                    p.activeBan = status.activeBan();
                    p.activeBanReason = status.reason();
                    if (!status.historyIps().isEmpty()) {
                        p.punishmentHistoryIps.addAll(status.historyIps());
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        markCorpusDirty();
        store.saveProfileAsync(toStoreRow(p));
    }

    // =========================================================================
    // Post-join evaluation, watchlist enforcement, events & alerts
    // =========================================================================

    private void checkWatchlistImmediate(Player player, Profile p) {
        if (player.isOp()) {
            return;
        }
        WatchRule matched = findMatchingWatchRule(p);
        if (matched != null && matched.action == WatchAction.KICK) {
            executeWatchAction(player, p, matched);
        }
    }

    private void evaluateImmediateChecksAfterJoin(Player player, Profile p) {
        if (player.isOp()) {
            return;
        }
        WatchRule matched = findMatchingWatchRule(p);
        if (matched != null) {
            executeWatchAction(player, p, matched);
            return;
        }
        if (alertBrandSpoof && p.brandSpoofed && spoofAlertedThisSession.add(player.getUniqueId())) {
            String mods = String.join(", ", snapshotSet(p.sessionMods));
            appendForensicsLog("ALERT SPOOFED_BRAND " + p.lastName + " ip=" + p.lastIp
                    + " brand=" + p.brand + " mods=" + mods);
            plugin.getLogger().warning("[Forensics] Client brand spoof detected for "
                    + p.lastName + " (" + p.lastIp + "): brand=" + p.brand + " mods=" + mods);
            String title = lang.format("trace.alert.brand-spoof", "brand", p.brand);
            String detail = "C2S mods: " + trimText(mods, 40);
            sendStaffAlert(title, p, detail, null);
            dispatchWebhook(
                    DiscordWebhookNotifier.AlertType.BRAND_SPOOF,
                    title,
                    p.lastName + " claimed vanilla brand while registering modded C2S channels.",
                    Map.of(
                            "Server", serverName,
                            "Player", p.lastName,
                            "IP", p.lastIp,
                            "Brand", p.brand,
                            "Mods", trimText(mods, 256)
                    ),
                    0xE67E22
            );
        }
    }

    private void scheduleAsyncCorrelationEvaluation(UUID uuid) {
        if (!plugin.isEnabled() || uuid == null) {
            return;
        }
        workerExecutor.execute(() -> {
            Profile target = profiles.get(uuid);
            if (target == null) {
                return;
            }
            Player onlineCheck = Bukkit.getPlayer(uuid);
            if (onlineCheck == null || !onlineCheck.isOnline() || onlineCheck.isOp()) {
                return;
            }

            Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
            AltCorrelationEngine.ProfileView targetView = views.get(uuid);
            if (targetView == null) {
                return;
            }
            AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());

            AltCorrelationEngine.ClusterInfo cluster = AltCorrelationEngine.findCluster(
                    uuid, views, corpus, this::lookupTemporal, this::lookupStaffRelation
            );
            if (!cluster.members().isEmpty()) {
                cachedClusterSizes.put(uuid, cluster.members().size());
            }

            List<AltCorrelationEngine.CorrelationResult> matches = AltCorrelationEngine.rankMatches(
                    targetView, views.values(), corpus,
                    this::lookupTemporal, this::lookupStaffRelation, 5
            );
            long now = System.currentTimeMillis();
            for (AltCorrelationEngine.CorrelationResult m : matches) {
                if (m.coOnlineSeparated()) {
                    continue;
                }
                Profile other = profiles.get(m.otherUuid());
                if (other == null) {
                    continue;
                }

                boolean banEvasion = m.otherBanned() && (m.hardLinked() || m.score() >= banEvasionAlertThreshold);
                boolean watchedPeer = isWatchedProfile(other) && (m.hardLinked() || m.score() >= banEvasionAlertThreshold);
                boolean highConfidenceAlt = m.hardLinked()
                        || (m.score() >= twinAlertThreshold
                        && (m.score() >= 85 || !target.firstPackCachedTier.isEmpty() || target.joins <= 3));

                if (!banEvasion && !watchedPeer && !highConfidenceAlt) {
                    continue;
                }
                String pk = ForensicsStore.pairKey(uuid, m.otherUuid());
                Long lastAlert = pairAlertCooldowns.get(pk);
                if (lastAlert != null && (now - lastAlert) < PAIR_ALERT_COOLDOWN_MS) {
                    continue;
                }
                pairAlertCooldowns.put(pk, now);

                String headline;
                if (banEvasion) {
                    headline = lang.format("trace.alert.ban-evasion", "score", m.score(), "other", m.otherName());
                } else if (watchedPeer) {
                    headline = lang.format("trace.alert.watched-peer", "score", m.score(), "other", m.otherName());
                } else {
                    headline = lang.format("trace.alert.high-alt", "score", m.score(), "other", m.otherName());
                }
                String summary = formatTopReasonsShort(m.pros(), 2);
                appendForensicsLog("ALERT " + (banEvasion ? "BAN_EVASION " : "ALT_MATCH ")
                        + target.lastName + " (" + target.lastIp + ") <-> "
                        + m.otherName() + " (" + other.lastIp + ") score=" + m.score() + "% " + summary);
                plugin.getLogger().warning("[Forensics] " + headline + ": "
                        + target.lastName + " <-> " + m.otherName() + " (" + summary + ")");

                String banReasonSnapshot = other.activeBanReason;
                if (plugin.isEnabled()) {
                    Bukkit.getScheduler().runTask(plugin, () -> {
                        Bukkit.getPluginManager().callEvent(new AltMatchDetectedEvent(
                                target.uuid, target.lastName, m.otherUuid(), m.otherName(), m, false
                        ));
                        if (banEvasion) {
                            Bukkit.getPluginManager().callEvent(new BanEvasionDetectedEvent(
                                    target.uuid, target.lastName, m.otherUuid(), m.otherName(), banReasonSnapshot, m, false
                            ));
                        }
                        sendStaffAlert(headline, target, summary, m.otherName());
                    });
                }

                Map<String, String> fields = new LinkedHashMap<>();
                fields.put("Server", serverName);
                fields.put("Player", target.lastName + " (" + target.lastIp + ")");
                fields.put("Matched Peer", m.otherName() + " (" + other.lastIp + ")");
                fields.put("Score", m.score() + "% (" + m.tier().labelEn() + ")");
                fields.put("Signals", summary);
                if (banEvasion && !banReasonSnapshot.isEmpty()) {
                    fields.put("Ban Reason", trimText(banReasonSnapshot, 128));
                }
                dispatchWebhook(
                        banEvasion ? DiscordWebhookNotifier.AlertType.BAN_EVASION : DiscordWebhookNotifier.AlertType.ALT_MATCH,
                        headline,
                        target.lastName + " correlated with " + m.otherName() + ".",
                        fields,
                        banEvasion ? 0xE74C3C : 0xF39C12
                );
                break;
            }
        });
    }

    private WatchRule findMatchingWatchRule(Profile p) {
        if (p == null) {
            return null;
        }
        List<String> keys = new ArrayList<>();
        if (!p.lastName.isEmpty()) {
            keys.add("nick:" + p.lastName.toLowerCase(Locale.ROOT));
        }
        if (!p.lastIp.isEmpty()) {
            keys.add("ip:" + p.lastIp.toLowerCase(Locale.ROOT));
            String sub = IpIntelClassifier.subnet24(p.lastIp);
            if (!sub.isEmpty()) {
                keys.add("subnet:" + sub);
            }
            IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);
            if (intel != null && !intel.asn().isEmpty()) {
                String a = intel.asn().toLowerCase(Locale.ROOT);
                keys.add("asn:" + a);
                if (a.startsWith("as") && a.length() > 2) {
                    keys.add("asn:" + a.substring(2));
                }
            }
        }
        if (!p.fingerprintHash.isEmpty()) {
            keys.add("hash:" + p.fingerprintHash.toLowerCase(Locale.ROOT));
        }
        for (String mod : snapshotSet(p.sessionMods)) {
            keys.add("mod:" + mod.toLowerCase(Locale.ROOT));
        }
        WatchRule best = null;
        for (String k : keys) {
            WatchRule rule = watchlist.get(k);
            if (rule != null && (best == null || rule.action.ordinal() > best.action.ordinal())) {
                best = rule;
            }
        }
        return best;
    }

    private boolean isWatchedProfile(Profile p) {
        return findMatchingWatchRule(p) != null;
    }

    private void executeWatchAction(Player player, Profile p, WatchRule rule) {
        boolean firstTrigger = alertedWatchThisSession.add(player.getUniqueId());
        if (firstTrigger || rule.action == WatchAction.KICK) {
            Bukkit.getPluginManager().callEvent(new WatchlistTriggeredEvent(
                    player.getUniqueId(),
                    player.getName(),
                    p.lastIp,
                    rule.key,
                    rule.action.name(),
                    rule.reason,
                    !Bukkit.isPrimaryThread()
            ));
        }
        switch (rule.action) {
            case KICK -> {
                appendForensicsLog("WATCH_KICK " + player.getName() + " ip=" + p.lastIp + " rule=" + rule.key);
                plugin.getLogger().warning("[Forensics] Watchlist KICK rule " + rule.key + " triggered for "
                        + player.getName() + " (" + p.lastIp + "): " + rule.reason);
                dispatchWebhook(
                        DiscordWebhookNotifier.AlertType.WATCHLIST_TRIGGER,
                        "Watchlist KICK · " + rule.key,
                        player.getName() + " was disconnected by watchlist rule.",
                        Map.of(
                                "Server", serverName,
                                "Player", player.getName(),
                                "IP", p.lastIp,
                                "Rule", rule.key,
                                "Action", "KICK",
                                "Reason", rule.reason.isEmpty() ? "—" : rule.reason
                        ),
                        0x9B59B6
                );
                player.kick(ChatUi.disconnectScreen(
                        lang.raw("trace.watch.disconnect-title"),
                        lang.raw("trace.watch.disconnect-body")
                ));
            }
            case MUTE -> {
                shadowMuted.add(player.getUniqueId());
                if (firstTrigger) {
                    appendForensicsLog("TRAP_MUTE " + player.getName() + " ip=" + p.lastIp
                            + " rule=" + rule.key + " brand=" + p.brand);
                    plugin.getLogger().warning("[Forensics] Shadow mute applied to " + player.getName()
                            + " (" + p.lastIp + ") via rule " + rule.key);
                    String title = lang.format("trace.alert.shadow-mute", "key", rule.key);
                    sendStaffAlert(title, p, rule.reason, null);
                    dispatchWebhook(
                            DiscordWebhookNotifier.AlertType.WATCHLIST_TRIGGER,
                            title,
                            player.getName() + " was shadow-muted by watchlist rule.",
                            Map.of(
                                    "Server", serverName,
                                    "Player", player.getName(),
                                    "IP", p.lastIp,
                                    "Rule", rule.key,
                                    "Action", "MUTE",
                                    "Reason", rule.reason.isEmpty() ? "—" : rule.reason
                            ),
                            0x9B59B6
                    );
                }
            }
            case ALERT -> {
                if (firstTrigger) {
                    appendForensicsLog("WATCH_ALERT " + player.getName() + " ip=" + p.lastIp + " rule=" + rule.key);
                    String title = lang.format("trace.alert.watch-hit", "key", rule.key);
                    sendStaffAlert(title, p, rule.reason, null);
                    dispatchWebhook(
                            DiscordWebhookNotifier.AlertType.WATCHLIST_TRIGGER,
                            title,
                            player.getName() + " matched watchlist alert rule.",
                            Map.of(
                                    "Server", serverName,
                                    "Player", player.getName(),
                                    "IP", p.lastIp,
                                    "Rule", rule.key,
                                    "Action", "ALERT",
                                    "Reason", rule.reason.isEmpty() ? "—" : rule.reason
                            ),
                            0x9B59B6
                    );
                }
            }
        }
    }

    private void sendStaffAlert(String title, Profile p, String detail, String compareWith) {
        Component hdr = ChatUi.header("▋", lang.raw("trace.alert.header-title"), title);
        Component r1 = ChatUi.rail(lang.raw("trace.alert.player-label"), p.lastName + " · " + p.lastIp, ChatUi.GOLD);
        Component r2 = ChatUi.rail(lang.raw("trace.alert.client-label"), formatCompactClient(p), ChatUi.SAND);
        Component r3 = ChatUi.rail(
                lang.raw("trace.alert.reason-label"),
                detail != null && !detail.isBlank() ? trimText(detail, 42) : lang.raw("trace.alert.default-reason"),
                ChatUi.CYAN
        );
        Component comparePill = compareWith != null
                ? ChatUi.pillRun(
                lang.raw("trace.alert.compare-pill"),
                ChatUi.GOLD,
                "/trace compare " + p.lastName + " " + compareWith,
                lang.raw("trace.alert.compare-hover"))
                : ChatUi.pillRun(
                lang.raw("trace.alert.alts-pill"),
                ChatUi.GOLD,
                "/trace alts " + p.lastName,
                lang.raw("trace.alert.alts-hover"));
        Component act = ChatUi.actions(
                ChatUi.pillRun(
                        lang.raw("trace.alert.profile-pill"),
                        ChatUi.CYAN,
                        "/trace profile " + p.lastName,
                        lang.raw("trace.alert.profile-hover")
                ),
                comparePill,
                ChatUi.pillSuggest(
                        lang.raw("trace.alert.watch-pill"),
                        ChatUi.CORAL,
                        "/trace watch add " + p.lastName + " mute ",
                        lang.raw("trace.alert.watch-hover")
                )
        );
        for (Player online : Bukkit.getOnlinePlayers()) {
            boolean allowed = stealthOpOnlyForensics
                    ? online.isOp()
                    : (online.isOp() || online.hasPermission(PERMISSION));
            if (allowed) {
                online.sendMessage(hdr);
                online.sendMessage(r1);
                online.sendMessage(r2);
                online.sendMessage(r3);
                online.sendMessage(act);
            }
        }
    }

    private void dispatchWebhook(
            DiscordWebhookNotifier.AlertType type,
            String title,
            String description,
            Map<String, String> fields,
            int colorRgb
    ) {
        if (webhookNotifier == null || !webhookNotifier.isEnabled()) {
            return;
        }
        webhookNotifier.sendAlertAsync(new DiscordWebhookNotifier.AlertPayload(
                type, title, description, fields, colorRgb, System.currentTimeMillis()
        ));
    }

    // =========================================================================
    // Corpus & snapshot mapping
    // =========================================================================

    private void markCorpusDirty() {
        if (profileMutationsSinceCorpus.incrementAndGet() >= 15) {
            corpusBuiltAtMs = 0L;
        }
    }

    private void rebuildCorpusStatsNow() {
        Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
        this.cachedCorpus = AltCorrelationEngine.CorpusStats.build(views.values(), ipIntelCache);
        this.corpusBuiltAtMs = System.currentTimeMillis();
        this.profileMutationsSinceCorpus.set(0);
    }

    private AltCorrelationEngine.CorpusStats getOrBuildCorpusStats(Collection<AltCorrelationEngine.ProfileView> views) {
        long now = System.currentTimeMillis();
        AltCorrelationEngine.CorpusStats cur = this.cachedCorpus;
        if (cur == null || (now - corpusBuiltAtMs) > 5L * 60_000L) {
            cur = AltCorrelationEngine.CorpusStats.build(views, ipIntelCache);
            this.cachedCorpus = cur;
            this.corpusBuiltAtMs = now;
            this.profileMutationsSinceCorpus.set(0);
        }
        return cur;
    }

    private AltCorrelationEngine.ProfileView buildSingleProfileView(Profile p) {
        Set<String> externalIps = new LinkedHashSet<>(p.punishmentHistoryIps);
        if (!p.authLastIp.isEmpty()) {
            externalIps.add(p.authLastIp);
        }
        int[] hoursCopy;
        synchronized (p.activeHours) {
            hoursCopy = Arrays.copyOf(p.activeHours, 24);
        }
        int stableSessions = countModeOccurrences(p.sensHistory, p.sensModePct);
        return new AltCorrelationEngine.ProfileView(
                p.uuid,
                p.lastName,
                snapshotSet(p.names),
                p.firstSeen,
                p.lastSeen,
                p.joins,
                p.accountCreatedAt,
                p.lastIp,
                new LinkedHashMap<>(p.ips),
                Collections.unmodifiableSet(externalIps),
                p.brand,
                p.brandSpoofed,
                p.proto,
                p.hostnameRaw,
                p.hostnameNorm,
                snapshotSet(p.sessionMods),
                snapshotSet(p.lifetimeMods),
                p.locale,
                p.viewDistance,
                p.skinParts,
                p.mainHand,
                p.particleVisibility,
                p.chatVisibility,
                p.chatColors,
                p.textFiltering,
                p.allowsListing,
                p.sensModePct,
                p.sensRaw,
                p.sensConf,
                p.sensSamples,
                stableSessions,
                p.firstPackDlMs,
                p.firstPackCachedTier,
                p.lastPackLoadMs,
                p.voiceInstalled,
                p.voiceConnected,
                p.voiceDisabled,
                p.loginStartUuid,
                hoursCopy,
                "",
                p.linkedDiscordId,
                p.linkedEmail,
                p.activeBan,
                p.activeBanReason,
                isWatchedProfile(p),
                p.packApplyMs,
                p.rttMinMs,
                p.rttMedMs,
                p.rttJitterMs,
                p.rttSamples,
                p.handshakeSeq,
                p.handshakeSeqHash,
                p.loginBotFlags
        );
    }

    private Map<UUID, AltCorrelationEngine.ProfileView> buildAllProfileViews() {
        Map<UUID, AltCorrelationEngine.ProfileView> out = new LinkedHashMap<>(profiles.size());
        for (Profile p : profiles.values()) {
            out.put(p.uuid, buildSingleProfileView(p));
        }
        return out;
    }

    private AltCorrelationEngine.PairTemporalStats lookupTemporal(UUID a, UUID b) {
        return temporalPairs.getOrDefault(ForensicsStore.pairKey(a, b), AltCorrelationEngine.PairTemporalStats.EMPTY);
    }

    private AltCorrelationEngine.StaffRelation lookupStaffRelation(UUID a, UUID b) {
        ForensicsStore.LoadedStaffLink link = staffLinks.get(ForensicsStore.pairKey(a, b));
        return link != null ? link.relation() : AltCorrelationEngine.StaffRelation.NONE;
    }

    // =========================================================================
    // /trace command & tab completer (100% localized via LangManager)
    // =========================================================================

    public static boolean isOpOrConsole(CommandSender sender) {
        return sender instanceof ConsoleCommandSender
                || sender instanceof RemoteConsoleCommandSender
                || sender.isOp();
    }

    private boolean canAccessForensics(CommandSender sender) {
        if (isOpOrConsole(sender)) {
            return true;
        }
        return !stealthOpOnlyForensics && sender.hasPermission(PERMISSION);
    }

    private boolean canAccessAdmin(CommandSender sender) {
        if (isOpOrConsole(sender)) {
            return true;
        }
        return !stealthOpOnlyForensics && sender.hasPermission(PERMISSION_ADMIN);
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!canAccessForensics(sender)) {
            if (stealthOpOnlyForensics) {
                sender.sendMessage(Component.text(lang.raw("stealth.unknown-command"), ChatUi.SAND));
            } else {
                sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                        .append(lang.text("common.no-permission", ChatUi.SAND)));
            }
            return true;
        }
        if (args.length == 0) {
            sendHelp(sender);
            return true;
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "help" -> sendHelp(sender);
            case "profile", "info" -> {
                if (args.length < 2) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("trace.error.usage-profile", ChatUi.SAND)));
                    return true;
                }
                sendProfileAsync(sender, args[1]);
            }
            case "alts" -> {
                if (args.length < 2) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("trace.error.usage-alts", ChatUi.SAND)));
                    return true;
                }
                boolean showAll = args.length >= 3 && "all".equalsIgnoreCase(args[2]);
                sendAltsAsync(sender, args[1], showAll);
            }
            case "compare", "cmp" -> {
                if (args.length < 3) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("trace.error.usage-compare", ChatUi.SAND)));
                    return true;
                }
                sendCompareAsync(sender, args[1], args[2]);
            }
            case "suspects" -> {
                int limit = 10;
                if (args.length >= 2) {
                    try {
                        limit = Math.max(1, Math.min(25, Integer.parseInt(args[1])));
                    } catch (NumberFormatException ignored) {
                    }
                }
                sendSuspectsAsync(sender, limit);
            }
            case "search", "find" -> {
                if (args.length < 2) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("trace.error.usage-search", ChatUi.SAND)));
                    return true;
                }
                sendSearchAsync(sender, args[1]);
            }
            case "link" -> handleStaffLink(sender, args, AltCorrelationEngine.StaffRelation.SAME_PERSON);
            case "unlink" -> handleStaffLink(sender, args, AltCorrelationEngine.StaffRelation.DIFFERENT_PEOPLE);
            case "recent" -> {
                int limit = 10;
                if (args.length >= 2) {
                    try {
                        limit = Math.max(1, Math.min(25, Integer.parseInt(args[1])));
                    } catch (NumberFormatException ignored) {
                    }
                }
                sendRecent(sender, limit);
            }
            case "ip" -> {
                if (args.length < 2) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("trace.error.usage-ip", ChatUi.SAND)));
                    return true;
                }
                handleIpLookup(sender, args[1]);
            }
            case "log" -> {
                int count = 15;
                if (args.length >= 2) {
                    try {
                        count = Math.max(1, Math.min(40, Integer.parseInt(args[1])));
                    } catch (NumberFormatException ignored) {
                    }
                }
                sendForensicsTailAsync(sender, count);
            }
            case "watch" -> handleWatch(sender, args);
            case "export" -> handleExport(sender, args);
            case "reload" -> handleReload(sender);
            default -> sendProfileAsync(sender, args[0]);
        }
        return true;
    }

    private void sendHelp(CommandSender sender) {
        String hover = lang.raw("common.hover-suggest");
        sender.sendMessage(ChatUi.header(
                "▋",
                lang.raw("trace.help.header-title"),
                lang.format("trace.help.header-subtitle", "count", profiles.size())
        ));
        sender.sendMessage(ChatUi.helpLine("/trace profile <player>", lang.raw("trace.help.profile"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace alts <player> [all]", lang.raw("trace.help.alts"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace compare <p1> <p2>", lang.raw("trace.help.compare"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace suspects [N]", lang.raw("trace.help.suspects"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace search <key:val>", lang.raw("trace.help.search"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace link <p1> <p2>", lang.raw("trace.help.link"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace unlink <p1> <p2>", lang.raw("trace.help.unlink"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace ip <player|ip>", lang.raw("trace.help.ip"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace recent [N]", lang.raw("trace.help.recent"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace log [N]", lang.raw("trace.help.log"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace watch list|add|remove", lang.raw("trace.help.watch"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace export <player> [json|md]", lang.raw("trace.help.export"), hover));
        sender.sendMessage(ChatUi.helpLine("/trace reload", lang.raw("trace.help.reload"), hover));
    }

    private void sendProfileAsync(CommandSender sender, String targetName) {
        Profile p = findProfileByName(targetName);
        if (p == null) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.profile-not-found", ChatUi.SAND, "player", targetName)));
            return;
        }
        workerExecutor.execute(() -> {
            enrichProfileCrossPluginSync(p, p.lastName, p.lastIp);
            Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
            AltCorrelationEngine.ProfileView v = views.get(p.uuid);
            if (v == null) {
                return;
            }
            AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());
            List<AltCorrelationEngine.CorrelationResult> topMatches = AltCorrelationEngine.rankMatches(
                    v, views.values(), corpus, this::lookupTemporal, this::lookupStaffRelation, 3
            );
            AltCorrelationEngine.ClusterInfo cluster = AltCorrelationEngine.findCluster(
                    p.uuid, views, corpus, this::lookupTemporal, this::lookupStaffRelation
            );
            if (!cluster.members().isEmpty()) {
                cachedClusterSizes.put(p.uuid, cluster.members().size());
            }
            IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);

            List<Component> lines = new ArrayList<>();
            boolean online = Bukkit.getPlayer(p.uuid) != null;
            String stateStr = lang.raw(online ? "common.online" : "common.offline");
            String bannedSuffix = v.activeBan() ? lang.raw("trace.profile.banned-suffix") : "";
            String statusSub = lang.format("trace.profile.status-subtitle",
                    "state", stateStr, "banned", bannedSuffix, "joins", p.joins);
            lines.add(ChatUi.header("▋", lang.format("trace.profile.header-title", "player", p.lastName), statusSub));

            int ipTotal = v.allKnownIps().size();
            String ipSummary = p.lastIp.isEmpty()
                    ? "—"
                    : p.lastIp + (ipTotal > 1 ? lang.format("trace.profile.total-ips", "total", ipTotal) : "");
            lines.add(ChatUi.rail(lang.raw("trace.profile.ip-label"), ipSummary, ChatUi.SAND));
            long nowMs = System.currentTimeMillis();
            if (intel != null) {
                String pTypeTag = !intel.proxyType().isEmpty() ? (" [" + intel.proxyType() + "]") : "";
                String riskTag = intel.riskScore() >= 40
                        ? lang.format("trace.profile.risk-tag", "risk", intel.riskScore()) : "";
                String netStr = intel.formatLocationRich()
                        + " · " + lang.raw(intel.netClass().i18nKey()) + pTypeTag + riskTag;
                TextColor netCol = intel.isSuspicious() ? ChatUi.CORAL
                        : (intel.netClass() == IpIntelClassifier.NetClass.MOBILE_CGNAT ? ChatUi.GOLD : ChatUi.MINT);
                lines.add(ChatUi.rail(lang.raw("trace.profile.network-label"), trimText(netStr, 44), netCol));
                String provStr = IpIntelClassifier.formatProvider(intel.asn(), intel.org(), lang.raw("net-class.unknown"));
                int subSurge = (surgeEnabled && !p.lastIp.isEmpty())
                        ? surgeTracker.getSubnet20Count(IpIntelClassifier.subnet20(p.lastIp), nowMs) : 0;
                int asnSurge = (surgeEnabled && !intel.asn().isEmpty())
                        ? surgeTracker.getAsnCount(intel.asn(), nowMs) : 0;
                String surgeNote = (subSurge >= surgeFreshThreshold)
                        ? lang.format("trace.profile.surge-subnet-tag", "count", subSurge)
                        : ((asnSurge >= surgeFreshThreshold)
                        ? lang.format("trace.profile.surge-asn-tag", "count", asnSurge) : "");
                lines.add(ChatUi.rail(lang.raw("trace.profile.provider-label"), trimText(provStr + surgeNote, 42),
                        surgeNote.isEmpty() ? ChatUi.SAND : ChatUi.CORAL));
            }

            if (p.rttSamples > 0 && p.rttMinMs > 0) {
                IpIntelClassifier.GeoRttVerdict rttVerdict = getGeoRttVerdict(p.uuid);
                String rttBase = lang.format("trace.profile.rtt-value",
                        "min", p.rttMinMs, "med", p.rttMedMs, "jitter", Math.max(0, p.rttJitterMs));
                if (rttVerdict.status().isMismatch()) {
                    String hover = lang.raw(rttVerdict.status().i18nKey())
                            + "\n" + formatGeoRttDetail(rttVerdict, p.rttMinMs);
                    Component rttComp = Component.text(rttBase + " · ", ChatUi.CORAL)
                            .append(Component.text(lang.raw("trace.profile.rtt-mismatch-tag"), ChatUi.CORAL))
                            .hoverEvent(HoverEvent.showText(Component.text(hover, ChatUi.SAND)));
                    lines.add(ChatUi.rail(lang.raw("trace.profile.rtt-label"), rttComp));
                } else {
                    String hoverTxt = rttVerdict.status() == IpIntelClassifier.GeoRttStatus.CONSISTENT
                            ? lang.format("trace.profile.rtt-consistent-hover",
                            "detail", formatGeoRttDetail(rttVerdict, p.rttMinMs), "samples", p.rttSamples)
                            : lang.format("trace.profile.rtt-samples-hover", "samples", p.rttSamples);
                    Component rttComp = Component.text(rttBase, ChatUi.SAND)
                            .hoverEvent(HoverEvent.showText(Component.text(hoverTxt, ChatUi.SAND)));
                    lines.add(ChatUi.rail(lang.raw("trace.profile.rtt-label"), rttComp));
                }
            }

            AltCorrelationEngine.TimezoneEstimate tzEst = AltCorrelationEngine.estimateTimezone(v.activeHours());
            if (tzEst.isAvailable()) {
                String estStr = lang.format("trace.profile.tz-value",
                        "offset", IpIntelClassifier.formatUtcOffset(tzEst.utcOffsetHours()),
                        "conf", tzEst.confidencePct());
                boolean tzConflict = false;
                String tzExtra = "";
                if (intel != null && intel.hasUtcOffset()) {
                    int ipOff = intel.utcOffsetHours();
                    int diff = AltCorrelationEngine.circularHourDiff(tzEst.utcOffsetHours(), ipOff);
                    if (tzEst.isConfident() && diff >= 4) {
                        tzConflict = true;
                        tzExtra = lang.format("trace.profile.tz-conflict-suffix",
                                "offset", IpIntelClassifier.formatUtcOffset(ipOff), "diff", diff);
                    } else {
                        tzExtra = lang.format("trace.profile.tz-ip-suffix",
                                "offset", IpIntelClassifier.formatUtcOffset(ipOff));
                    }
                }
                String sleepHover = lang.format("trace.profile.tz-hover",
                        "start", String.format(Locale.ROOT, "%02d", tzEst.sleepStartUtc()),
                        "end", String.format(Locale.ROOT, "%02d", tzEst.sleepEndUtc()),
                        "slots", tzEst.totalSlots());
                Component tzComp = Component.text(estStr + tzExtra, tzConflict ? ChatUi.CORAL : ChatUi.SAND)
                        .hoverEvent(HoverEvent.showText(Component.text(sleepHover, ChatUi.SAND)));
                lines.add(ChatUi.rail(lang.raw("trace.profile.tz-label"), tzComp));
            }

            String clientStr = (p.brand.isEmpty() ? "?" : p.brand)
                    + " · " + lang.format("trace.profile.protocol-tag", "proto", p.proto)
                    + (p.brandSpoofed ? lang.raw("trace.profile.spoofed-tag") : "");
            lines.add(ChatUi.rail(lang.raw("trace.profile.client-label"), clientStr, p.brandSpoofed ? ChatUi.CORAL : ChatUi.SAND));
            if (!p.handshakeSeqHash.isEmpty() || !p.loginBotFlags.isEmpty()) {
                String hsLabel = p.handshakeSeqHash.isEmpty() ? "—" : p.handshakeSeqHash;
                String botNote = p.loginBotFlags.isEmpty() ? "" : (" · " + p.loginBotFlags);
                TextColor hsCol = (p.loginBotFlags.contains("PACK_FAKE_APPLY") || p.loginBotFlags.contains("NO_BRAND"))
                        ? ChatUi.CORAL
                        : (!p.loginBotFlags.isEmpty() ? ChatUi.GOLD : ChatUi.CYAN);
                StringBuilder hsHover = new StringBuilder(lang.format("trace.profile.handshake-hover-seq",
                        "seq", p.handshakeSeq.isEmpty() ? lang.raw("common.none") : p.handshakeSeq));
                if (!p.loginBotFlags.isEmpty()) {
                    hsHover.append("\n").append(lang.format("trace.profile.handshake-hover-flags", "flags", p.loginBotFlags));
                }
                Component hsComp = Component.text(trimText(hsLabel + botNote, 40), hsCol)
                        .hoverEvent(HoverEvent.showText(Component.text(hsHover.toString(), ChatUi.SAND)));
                lines.add(ChatUi.rail(lang.raw("trace.profile.handshake-label"), hsComp));
            }
            if (!p.hostnameRaw.isEmpty()) {
                lines.add(ChatUi.rail(lang.raw("trace.profile.hostname-label"), trimText(p.hostnameRaw, 38), ChatUi.CYAN));
            }

            Set<String> mods = v.effectiveMods();
            Component modsComp;
            if (mods.isEmpty()) {
                modsComp = Component.text(lang.raw("trace.profile.no-custom-mods"), ChatUi.MUTED);
            } else {
                String fullMods = String.join(", ", mods);
                modsComp = Component.text(lang.format("trace.profile.mods-hover", "count", mods.size()), ChatUi.CYAN)
                        .hoverEvent(HoverEvent.showText(Component.text(fullMods, ChatUi.SAND)));
            }
            String vcTag = p.voiceInstalled
                    ? (p.voiceConnected ? lang.raw("trace.profile.voice-online") : lang.raw("trace.profile.voice-installed"))
                    : "";
            lines.add(ChatUi.rail(lang.raw("trace.profile.mods-label"), modsComp.append(Component.text(vcTag, ChatUi.MINT))));

            String optStr = (p.locale.isEmpty() ? "?" : p.locale)
                    + " · " + lang.format("trace.profile.view-distance", "vd", p.viewDistance)
                    + " · " + lang.format("trace.profile.skin-mask", "mask", Integer.toHexString(Math.max(0, p.skinParts)))
                    + ("LEFT".equalsIgnoreCase(p.mainHand) ? lang.raw("trace.profile.left-handed") : "")
                    + (p.textFiltering ? lang.raw("trace.profile.text-filter") : "");
            lines.add(ChatUi.rail(lang.raw("trace.profile.settings-label"), optStr, ChatUi.SAND));

            String sensStr = p.sensModePct >= 0
                    ? lang.format("trace.profile.mouse-value",
                    "pct", p.sensModePct,
                    "conf", Math.round(p.sensConf * 100.0),
                    "samples", p.sensSamples)
                    : lang.raw("trace.profile.mouse-collecting");
            lines.add(ChatUi.rail(lang.raw("trace.profile.mouse-label"), sensStr, p.sensModePct >= 0 ? ChatUi.GOLD : ChatUi.MUTED));

            String packStr;
            TextColor packCol = ChatUi.MINT;
            if ("STRONG".equals(p.firstPackCachedTier)) {
                packStr = lang.format("trace.profile.pack-cache-strong", "ms", p.firstPackDlMs);
                packCol = ChatUi.CORAL;
            } else if ("LIKELY".equals(p.firstPackCachedTier)) {
                packStr = lang.format("trace.profile.pack-cache-likely", "ms", p.firstPackDlMs);
                packCol = ChatUi.GOLD;
            } else if (p.lastPackLoadMs >= 0) {
                String applyPart = p.packApplyMs >= 0L
                        ? lang.format("trace.profile.pack-apply-suffix", "apply", p.packApplyMs)
                        : "";
                packStr = lang.format("trace.profile.pack-loaded",
                        "load", p.lastPackLoadMs, "dl", p.packDownloadMs, "apply", applyPart);
            } else {
                packStr = lang.raw("trace.profile.pack-unrecorded");
                packCol = ChatUi.MUTED;
            }
            lines.add(ChatUi.rail(lang.raw("trace.profile.pack-label"), packStr, packCol));

            List<String> links = new ArrayList<>();
            if (!v.linkedTelegram().isEmpty()) {
                links.add(lang.format("trace.profile.link-telegram", "handle", v.linkedTelegram()));
            }
            if (!v.linkedDiscordId().isEmpty()) {
                links.add(lang.raw("trace.profile.link-discord"));
            }
            if (!v.loginStartUuid().isEmpty()) {
                links.add(lang.raw("trace.profile.link-client-uuid"));
            }
            if (v.activeBan()) {
                links.add(lang.raw("trace.profile.link-active-ban"));
            }
            if (!links.isEmpty()) {
                lines.add(ChatUi.rail(
                        lang.raw("trace.profile.links-label"),
                        String.join(" · ", links),
                        v.activeBan() ? ChatUi.CORAL : ChatUi.CYAN
                ));
            }

            if (cluster.members().size() > 1) {
                String banTag = cluster.hasBannedMember() ? lang.raw("trace.profile.cluster-has-ban") : "";
                lines.add(ChatUi.rail(
                        lang.raw("trace.profile.cluster-label"),
                        lang.format("trace.profile.cluster-summary",
                                "count", cluster.members().size(),
                                "max", cluster.maxEdgeScore(),
                                "ban", banTag),
                        cluster.hasBannedMember() ? ChatUi.CORAL : ChatUi.GOLD
                ));
            }

            if (!topMatches.isEmpty()) {
                List<Component> matchRows = new ArrayList<>();
                for (AltCorrelationEngine.CorrelationResult m : topMatches) {
                    if (m.score() < 25 && !m.sameIp() && !m.hardLinked() && !m.coOnlineSeparated()) {
                        continue;
                    }
                    TextColor c = colorForTier(m.tier());
                    String note = m.coOnlineSeparated()
                            ? lang.raw("trace.profile.co-online-note")
                            : lang.raw(m.tier().i18nKey());
                    Component row = Component.text(m.otherName(), ChatUi.GOLD)
                            .append(Component.text(" · ", ChatUi.RAIL))
                            .append(Component.text(m.score() + "% · " + note, c));
                    matchRows.add(ChatUi.railText(row));
                }
                if (!matchRows.isEmpty()) {
                    lines.add(ChatUi.railText(lang.raw("trace.profile.top-matches"), ChatUi.MUTED));
                    lines.addAll(matchRows);
                }
            }

            lines.add(ChatUi.actions(
                    ChatUi.pillRun(
                            lang.raw("trace.profile.alts-pill"), ChatUi.GOLD,
                            "/trace alts " + p.lastName, lang.raw("trace.profile.alts-hover")
                    ),
                    ChatUi.pillRun(
                            lang.raw("trace.profile.ip-pill"), ChatUi.CYAN,
                            "/trace ip " + p.lastName, lang.raw("trace.profile.ip-hover")
                    ),
                    ChatUi.pillSuggest(
                            lang.raw("trace.profile.mute-pill"), ChatUi.CORAL,
                            "/trace watch add " + p.lastName + " mute ", lang.raw("trace.profile.mute-hover")
                    ),
                    ChatUi.pillRun(
                            lang.raw("trace.profile.export-pill"), ChatUi.MINT,
                            "/trace export " + p.lastName + " md", lang.raw("trace.profile.export-hover")
                    )
            ));

            deliverLinesSync(sender, lines);
        });
    }

    private void sendAltsAsync(CommandSender sender, String targetName, boolean showAll) {
        Profile p = findProfileByName(targetName);
        if (p == null) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.profile-not-found", ChatUi.SAND, "player", targetName)));
            return;
        }
        workerExecutor.execute(() -> {
            enrichProfileCrossPluginSync(p, p.lastName, p.lastIp);
            Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
            AltCorrelationEngine.ProfileView target = views.get(p.uuid);
            if (target == null) {
                return;
            }
            AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());
            AltCorrelationEngine.ClusterInfo cluster = AltCorrelationEngine.findCluster(
                    p.uuid, views, corpus, this::lookupTemporal, this::lookupStaffRelation
            );
            if (!cluster.members().isEmpty()) {
                cachedClusterSizes.put(p.uuid, cluster.members().size());
            }
            List<AltCorrelationEngine.CorrelationResult> matches = AltCorrelationEngine.rankMatches(
                    target, views.values(), corpus, this::lookupTemporal, this::lookupStaffRelation, 15
            );

            List<Component> lines = new ArrayList<>();
            lines.add(ChatUi.header(
                    "▋",
                    lang.format("trace.alts.header-title", "player", p.lastName),
                    cluster.members().size() > 1
                            ? lang.format("trace.alts.cluster-subtitle", "count", cluster.members().size())
                            : lang.raw("trace.alts.single-subtitle")
            ));

            if (cluster.members().size() > 1) {
                List<String> memberNames = new ArrayList<>();
                for (UUID u : cluster.members()) {
                    AltCorrelationEngine.ProfileView mv = views.get(u);
                    if (mv != null) {
                        memberNames.add(mv.lastName() + (mv.activeBan() ? lang.raw("trace.alts.banned-tag") : ""));
                    }
                }
                lines.add(ChatUi.rail(
                        lang.raw("trace.alts.cluster-label"),
                        trimText(String.join(", ", memberNames), 40),
                        cluster.hasBannedMember() ? ChatUi.CORAL : ChatUi.GOLD
                ));
            }

            int shown = 0;
            for (AltCorrelationEngine.CorrelationResult m : matches) {
                if (!showAll && m.score() < 35 && !m.sameIp() && !m.hardLinked() && !m.coOnlineSeparated()) {
                    continue;
                }
                shown++;
                TextColor col = colorForTier(m.tier());
                String badge = m.coOnlineSeparated()
                        ? lang.raw("trace.alts.co-online-badge")
                        : (m.hardLinked() ? lang.raw("trace.alts.hard-linked-badge") : lang.raw(m.tier().i18nKey()));
                String banSuffix = m.otherBanned() ? lang.raw("trace.alts.ban-inline") : "";
                Component compareBtn = ChatUi.pillRun(
                        lang.raw("trace.alts.compare-pill"),
                        ChatUi.CYAN,
                        "/trace compare " + p.lastName + " " + m.otherName(),
                        lang.raw("trace.alts.compare-hover")
                );
                Component row = Component.text(m.otherName(), ChatUi.GOLD)
                        .append(Component.text(" · ", ChatUi.RAIL))
                        .append(Component.text(m.score() + "% · " + badge + banSuffix + " ", col))
                        .append(compareBtn);
                lines.add(ChatUi.railText(row));
                if (shown >= 10) {
                    break;
                }
            }
            if (shown == 0) {
                lines.add(ChatUi.railText(lang.raw("trace.alts.no-matches"), ChatUi.MINT));
            }
            deliverLinesSync(sender, lines);
        });
    }

    private void sendCompareAsync(CommandSender sender, String nickA, String nickB) {
        Profile pa = findProfileByName(nickA);
        Profile pb = findProfileByName(nickB);
        if (pa == null) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.profile-not-found", ChatUi.SAND, "player", nickA)));
            return;
        }
        if (pb == null) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.profile-not-found", ChatUi.SAND, "player", nickB)));
            return;
        }
        if (pa.uuid.equals(pb.uuid)) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.same-account", ChatUi.SAND)));
            return;
        }
        workerExecutor.execute(() -> {
            enrichProfileCrossPluginSync(pa, pa.lastName, pa.lastIp);
            enrichProfileCrossPluginSync(pb, pb.lastName, pb.lastIp);
            Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
            AltCorrelationEngine.ProfileView va = views.get(pa.uuid);
            AltCorrelationEngine.ProfileView vb = views.get(pb.uuid);
            if (va == null || vb == null) {
                return;
            }
            AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());
            AltCorrelationEngine.CorrelationResult res = AltCorrelationEngine.compare(
                    va, vb, corpus, lookupTemporal(pa.uuid, pb.uuid), lookupStaffRelation(pa.uuid, pb.uuid)
            );

            List<Component> lines = new ArrayList<>();
            lines.add(ChatUi.header(
                    "▋",
                    lang.raw("trace.compare.header-title"),
                    lang.format("trace.compare.header-subtitle", "a", pa.lastName, "b", pb.lastName)
            ));
            lines.add(ChatUi.rail(
                    lang.raw("trace.compare.verdict-label"),
                    res.score() + "% · " + lang.raw(res.tier().i18nKey()),
                    colorForTier(res.tier())
            ));

            if (!res.pros().isEmpty()) {
                lines.add(ChatUi.railText(lang.raw("trace.compare.pros-heading"), ChatUi.MINT));
                for (AltCorrelationEngine.EvidenceItem e : res.pros()) {
                    lines.add(ChatUi.rail("+" + e.points() + " " + e.category(), trimText(e.detail(), 36), ChatUi.SAND));
                }
            }
            if (!res.contras().isEmpty()) {
                lines.add(ChatUi.railText(lang.raw("trace.compare.contras-heading"), ChatUi.CYAN));
                for (AltCorrelationEngine.EvidenceItem e : res.contras()) {
                    lines.add(ChatUi.rail(e.points() + " " + e.category(), trimText(e.detail(), 36), ChatUi.MUTED));
                }
            }
            if (res.pros().isEmpty() && res.contras().isEmpty()) {
                lines.add(ChatUi.railText(lang.raw("trace.compare.no-signals"), ChatUi.MUTED));
            }
            lines.add(ChatUi.actions(
                    ChatUi.pillSuggest(
                            lang.raw("trace.compare.link-pill"), ChatUi.CORAL,
                            "/trace link " + pa.lastName + " " + pb.lastName + " ",
                            lang.raw("trace.compare.link-hover")
                    ),
                    ChatUi.pillSuggest(
                            lang.raw("trace.compare.unlink-pill"), ChatUi.MINT,
                            "/trace unlink " + pa.lastName + " " + pb.lastName + " ",
                            lang.raw("trace.compare.unlink-hover")
                    )
            ));
            deliverLinesSync(sender, lines);
        });
    }

    private void sendSuspectsAsync(CommandSender sender, int limit) {
        workerExecutor.execute(() -> {
            Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
            AltCorrelationEngine.CorpusStats corpus = getOrBuildCorpusStats(views.values());
            List<AltCorrelationEngine.ProfileView> list = new ArrayList<>(views.values());

            record SuspectPair(AltCorrelationEngine.ProfileView a, AltCorrelationEngine.ProfileView b,
                               AltCorrelationEngine.CorrelationResult res) {
            }
            List<SuspectPair> pairs = new ArrayList<>();

            int n = list.size();
            for (int i = 0; i < n; i++) {
                AltCorrelationEngine.ProfileView a = list.get(i);
                for (int j = i + 1; j < n; j++) {
                    AltCorrelationEngine.ProfileView b = list.get(j);
                    AltCorrelationEngine.CorrelationResult res = AltCorrelationEngine.compare(
                            a, b, corpus, lookupTemporal(a.uuid(), b.uuid()), lookupStaffRelation(a.uuid(), b.uuid())
                    );
                    if (!res.coOnlineSeparated() && (res.hardLinked() || res.score() >= 55)) {
                        pairs.add(new SuspectPair(a, b, res));
                    }
                }
            }
            pairs.sort(Comparator.comparingInt((SuspectPair sp) -> sp.res().score()).reversed());

            List<Component> lines = new ArrayList<>();
            lines.add(ChatUi.header(
                    "▋",
                    lang.raw("trace.suspects.header-title"),
                    lang.format("trace.suspects.header-subtitle", "count", pairs.size())
            ));
            int shown = 0;
            for (SuspectPair sp : pairs) {
                boolean anyBan = sp.a().activeBan() || sp.b().activeBan();
                Component cmp = ChatUi.pillRun(
                        lang.raw("trace.suspects.inspect-pill"),
                        ChatUi.CYAN,
                        "/trace compare " + sp.a().lastName() + " " + sp.b().lastName(),
                        lang.raw("trace.suspects.inspect-hover")
                );
                Component row = Component.text(sp.a().lastName() + " & " + sp.b().lastName(), ChatUi.GOLD)
                        .append(Component.text(" · ", ChatUi.RAIL))
                        .append(Component.text(
                                sp.res().score() + "%" + (anyBan ? lang.raw("trace.suspects.ban-inline") : " "),
                                colorForTier(sp.res().tier())
                        ))
                        .append(cmp);
                lines.add(ChatUi.railText(row));
                if (++shown >= limit) {
                    break;
                }
            }
            if (shown == 0) {
                lines.add(ChatUi.railText(lang.raw("trace.suspects.no-suspects"), ChatUi.MINT));
            }
            deliverLinesSync(sender, lines);
        });
    }

    private void sendSearchAsync(CommandSender sender, String query) {
        String clean = query.trim();
        int colon = clean.indexOf(':');
        if (colon <= 0 || colon == clean.length() - 1) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.usage-search", ChatUi.SAND)));
            return;
        }
        String field = clean.substring(0, colon).toLowerCase(Locale.ROOT);
        String val = clean.substring(colon + 1).trim().toLowerCase(Locale.ROOT);

        workerExecutor.execute(() -> {
            Map<UUID, AltCorrelationEngine.ProfileView> views = buildAllProfileViews();
            List<AltCorrelationEngine.ProfileView> hits = new ArrayList<>();
            for (AltCorrelationEngine.ProfileView v : views.values()) {
                boolean match = switch (field) {
                    case "ip" -> v.allKnownIps().contains(val);
                    case "subnet" -> v.allKnownIps().stream().anyMatch(ip ->
                            ip.startsWith(val) || IpIntelClassifier.subnet24(ip).equals(val));
                    case "asn" -> v.allKnownIps().stream().anyMatch(ip -> {
                        IpIntelClassifier.IpIntelRecord r = ipIntelCache.get(ip);
                        return r != null && (r.asn().equalsIgnoreCase(val)
                                || r.asn().equalsIgnoreCase("as" + val));
                    });
                    case "mod" -> v.lifetimeModNamespaces().stream().anyMatch(m -> m.contains(val));
                    case "brand" -> v.brand().toLowerCase(Locale.ROOT).contains(val);
                    case "host" -> v.hostnameRaw().toLowerCase(Locale.ROOT).contains(val);
                    case "sens" -> {
                        try {
                            int target = Integer.parseInt(val.replace("%", ""));
                            yield v.sensModePct() >= 0 && Math.abs(v.sensModePct() - target) <= 1;
                        } catch (NumberFormatException ex) {
                            yield false;
                        }
                    }
                    case "tg", "telegram" -> !v.linkedTelegram().isEmpty()
                            && v.linkedTelegram().toLowerCase(Locale.ROOT).contains(val.replace("@", ""));
                    case "hash" -> {
                        Profile pr = profiles.get(v.uuid());
                        yield pr != null && pr.fingerprintHash.equalsIgnoreCase(val);
                    }
                    case "hs", "handshake" -> !v.handshakeSeqHash().isEmpty()
                            && (v.handshakeSeqHash().equalsIgnoreCase(val)
                            || v.handshakeSeq().toLowerCase(Locale.ROOT).contains(val));
                    case "city", "rdns" -> v.allKnownIps().stream().anyMatch(ip -> {
                        IpIntelClassifier.IpIntelRecord r = ipIntelCache.get(ip);
                        if (r == null) {
                            return false;
                        }
                        return r.city().toLowerCase(Locale.ROOT).contains(val)
                                || r.rdnsCity().toLowerCase(Locale.ROOT).contains(val)
                                || r.rdns().toLowerCase(Locale.ROOT).contains(val);
                    });
                    default -> false;
                };
                if (match) {
                    hits.add(v);
                }
            }
            hits.sort(Comparator.comparingLong(AltCorrelationEngine.ProfileView::lastSeen).reversed());

            List<Component> lines = new ArrayList<>();
            lines.add(ChatUi.header(
                    "▋",
                    lang.format("trace.search.header-title", "field", field, "value", val),
                    lang.format("trace.search.header-subtitle", "count", hits.size())
            ));
            int shown = 0;
            for (AltCorrelationEngine.ProfileView h : hits) {
                Component pill = ChatUi.pillRun(
                        lang.raw("trace.search.profile-pill"),
                        ChatUi.CYAN,
                        "/trace profile " + h.lastName(),
                        lang.raw("trace.search.profile-hover")
                );
                Component row = Component.text(h.lastName(), ChatUi.GOLD)
                        .append(Component.text(" · " + h.lastIp() + " ", ChatUi.SAND))
                        .append(pill);
                lines.add(ChatUi.railText(row));
                if (++shown >= 15) {
                    break;
                }
            }
            if (shown == 0) {
                lines.add(ChatUi.railText(lang.raw("trace.search.no-results"), ChatUi.MUTED));
            }
            deliverLinesSync(sender, lines);
        });
    }

    private void handleStaffLink(CommandSender sender, String[] args, AltCorrelationEngine.StaffRelation relation) {
        if (args.length < 3) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.usage-link", ChatUi.SAND, "sub", args[0].toLowerCase(Locale.ROOT))));
            return;
        }
        Profile pa = findProfileByName(args[1]);
        Profile pb = findProfileByName(args[2]);
        if (pa == null || pb == null || pa.uuid.equals(pb.uuid)) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.two-profiles-not-found", ChatUi.SAND)));
            return;
        }
        String pk = ForensicsStore.pairKey(pa.uuid, pb.uuid);
        if (args.length >= 4 && "clear".equalsIgnoreCase(args[3])) {
            staffLinks.remove(pk);
            store.deleteStaffLinkAsync(pa.uuid, pb.uuid);
            sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                    .append(lang.text("trace.link.cleared", ChatUi.SAND, "a", pa.lastName, "b", pb.lastName)));
            return;
        }
        String reason = args.length >= 4
                ? String.join(" ", Arrays.copyOfRange(args, 3, args.length))
                : lang.raw("trace.link.default-reason");
        ForensicsStore.LoadedStaffLink link = new ForensicsStore.LoadedStaffLink(
                pa.uuid, pb.uuid, relation, reason, sender.getName(), System.currentTimeMillis()
        );
        staffLinks.put(pk, link);
        store.saveStaffLinkAsync(link);
        appendForensicsLog("STAFF_LINK " + relation.name() + " " + pa.lastName + " <-> " + pb.lastName
                + " by=" + sender.getName() + " reason=" + reason);
        String msgKey = relation == AltCorrelationEngine.StaffRelation.SAME_PERSON
                ? "trace.link.same-person"
                : "trace.link.different-people";
        sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                .append(lang.text(msgKey, ChatUi.SAND, "a", pa.lastName, "b", pb.lastName)));
    }

    private void sendRecent(CommandSender sender, int limit) {
        sender.sendMessage(ChatUi.header(
                "▋",
                lang.raw("trace.recent.header-title"),
                lang.raw("trace.recent.header-subtitle")
        ));
        List<UUID> snapshot;
        synchronized (recentOrder) {
            snapshot = new ArrayList<>(recentOrder);
        }
        if (snapshot.isEmpty()) {
            sender.sendMessage(ChatUi.railText(lang.raw("trace.recent.empty"), ChatUi.MUTED));
            return;
        }
        int shown = 0;
        for (UUID uid : snapshot) {
            Profile p = profiles.get(uid);
            if (p == null) {
                continue;
            }
            String when = timeFmt.format(Instant.ofEpochMilli(p.lastSeen));
            IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);
            boolean susp = intel != null && intel.isSuspicious();
            String flag = p.brandSpoofed
                    ? lang.raw("trace.recent.flag-spoof")
                    : (susp
                    ? lang.raw("trace.recent.flag-vpn")
                    : ("STRONG".equals(p.firstPackCachedTier) ? lang.raw("trace.recent.flag-cache") : ""));
            Component pill = ChatUi.pillRun(
                    lang.raw("trace.recent.profile-pill"),
                    ChatUi.CYAN,
                    "/trace profile " + p.lastName,
                    lang.raw("trace.recent.profile-hover")
            );
            Component row = Component.text(p.lastName, susp || p.brandSpoofed ? ChatUi.CORAL : ChatUi.GOLD)
                    .append(Component.text(" · " + when + flag + " ", ChatUi.SAND))
                    .append(pill);
            sender.sendMessage(ChatUi.railText(row));
            if (++shown >= limit) {
                break;
            }
        }
    }

    private void handleIpLookup(CommandSender sender, String targetArg) {
        String ip;
        Profile resolved = null;
        String clean = targetArg.trim();
        if (clean.matches("^\\d{1,3}(\\.\\d{1,3}){3}$") || clean.contains(":")) {
            ip = IpIntelClassifier.normalizeIp(clean);
        } else {
            resolved = findProfileByName(clean);
            if (resolved == null || resolved.lastIp.isEmpty()) {
                sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                        .append(lang.text("trace.error.profile-or-ip-not-found", ChatUi.SAND, "target", clean)));
                return;
            }
            ip = resolved.lastIp;
        }
        if (!IpIntelClassifier.isPublicRoutableIp(ip)) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.local-or-invalid-ip", ChatUi.SAND, "ip", ip)));
            return;
        }
        IpIntelClassifier.IpIntelRecord cached = ipIntelCache.get(ip);
        long now = System.currentTimeMillis();
        boolean recentlyDeepChecked = (now - ipDeepCheckAttemptedAt.getOrDefault(ip, 0L)) < 10L * 60_000L;
        if (cached != null
                && (now - cached.fetchedAt()) < ipIntelTtlMs
                && (cached.riskScore() >= 0 || recentlyDeepChecked)) {
            sendIpIntelCard(sender, ip, resolved, cached);
            return;
        }
        putBounded(ipDeepCheckAttemptedAt, ip, now, 1024);
        sender.sendMessage(Component.text("▸ ", ChatUi.GOLD)
                .append(lang.text("trace.ip.fetching-deep", ChatUi.SAND, "ip", ip)));
        final Profile profRef = resolved;
        final IpIntelClassifier classifier = this.ipClassifier;
        workerExecutor.execute(() -> {
            IpIntelClassifier.IpIntelRecord intel = classifier.fetchSync(ip, true);
            if (intel == null) {
                deliverLinesSync(sender, List.of(
                        Component.text("✖ ", ChatUi.CORAL)
                                .append(lang.text("trace.error.ip-intel-failed", ChatUi.SAND, "ip", ip))
                ));
                return;
            }
            ipIntelCache.put(ip, intel);
            ipIntelFailedAt.remove(ip);
            store.saveIpIntelAsync(intel);
            markCorpusDirty();
            if (plugin.isEnabled()) {
                Bukkit.getScheduler().runTask(plugin, () ->
                        sendIpIntelCard(sender, ip, profRef, intel));
            }
        });
    }

    private void sendIpIntelCard(CommandSender sender, String ip, Profile resolved, IpIntelClassifier.IpIntelRecord intel) {
        String playerName = resolved != null ? resolved.lastName : "";
        String sub = !playerName.isEmpty() ? (playerName + " · " + ip) : ip;
        long now = System.currentTimeMillis();
        sender.sendMessage(ChatUi.header("▋", lang.raw("trace.ip.header-title"), sub));

        String geoBase = intel.formatLocationRich();
        if (!intel.region().isEmpty()
                && !geoBase.toLowerCase(Locale.ROOT).contains(intel.region().toLowerCase(Locale.ROOT))) {
            geoBase = geoBase + ", " + intel.region();
        }
        if (intel.hasUtcOffset()) {
            geoBase = geoBase + " · " + IpIntelClassifier.formatUtcOffset(intel.utcOffsetHours());
        }
        sender.sendMessage(ChatUi.rail(lang.raw("trace.ip.geo-label"), trimText(geoBase, 44), ChatUi.SAND));

        String provBase = IpIntelClassifier.formatProvider(intel.asn(), intel.org(), lang.raw("net-class.unknown"));
        int subSurge = surgeEnabled ? surgeTracker.getSubnet20Count(IpIntelClassifier.subnet20(ip), now) : 0;
        int asnSurge = (surgeEnabled && !intel.asn().isEmpty()) ? surgeTracker.getAsnCount(intel.asn(), now) : 0;
        String surgeNote = (subSurge >= surgeFreshThreshold)
                ? lang.format("trace.profile.surge-subnet-tag", "count", subSurge)
                : ((asnSurge >= surgeFreshThreshold)
                ? lang.format("trace.profile.surge-asn-tag", "count", asnSurge) : "");
        sender.sendMessage(ChatUi.rail(
                lang.raw("trace.ip.provider-label"),
                trimText(provBase + surgeNote, 42),
                surgeNote.isEmpty() ? ChatUi.GOLD : ChatUi.CORAL
        ));

        String rdnsText = intel.rdns().isEmpty() ? "—" : trimText(intel.rdns(), 38);
        if (!intel.rdnsCity().isEmpty()) {
            Component rdnsComp = Component.text(rdnsText, ChatUi.CYAN)
                    .hoverEvent(HoverEvent.showText(Component.text(
                            lang.format("trace.ip.rdns-city-hover", "city", intel.rdnsCity()), ChatUi.SAND)));
            sender.sendMessage(ChatUi.rail(lang.raw("trace.ip.rdns-label"), rdnsComp));
        } else {
            sender.sendMessage(ChatUi.rail(lang.raw("trace.ip.rdns-label"), rdnsText, ChatUi.CYAN));
        }

        String netLabel = lang.raw(intel.netClass().i18nKey())
                + (!intel.proxyType().isEmpty() ? (" [" + intel.proxyType() + "]") : "")
                + (intel.riskScore() >= 0 ? lang.format("trace.ip.risk-full-tag", "risk", intel.riskScore()) : "");
        TextColor clsCol = intel.isSuspicious() ? ChatUi.CORAL
                : ((intel.netClass() == IpIntelClassifier.NetClass.MOBILE_CGNAT || intel.riskScore() >= 40)
                ? ChatUi.GOLD : ChatUi.MINT);
        sender.sendMessage(ChatUi.rail(lang.raw("trace.ip.net-type-label"), trimText(netLabel, 44), clsCol));

        if (resolved != null && resolved.rttSamples > 0 && resolved.rttMinMs > 0
                && (resolved.rttIp.isEmpty() || resolved.rttIp.equals(ip))) {
            IpIntelClassifier classifier = this.ipClassifier;
            IpIntelClassifier.GeoRttVerdict verdict = (geoRttEnabled && classifier != null)
                    ? classifier.evaluateGeoRtt(intel, resolved.rttMinMs, resolved.rttMedMs, resolved.rttJitterMs, resolved.rttSamples)
                    : IpIntelClassifier.GeoRttVerdict.UNKNOWN;
            String rttText = lang.format("trace.profile.rtt-value",
                    "min", resolved.rttMinMs, "med", resolved.rttMedMs, "jitter", Math.max(0, resolved.rttJitterMs));
            if (verdict.status().isMismatch()) {
                Component rttComp = Component.text(rttText + " · " + lang.raw("trace.profile.rtt-mismatch-tag"), ChatUi.CORAL)
                        .hoverEvent(HoverEvent.showText(Component.text(
                                lang.raw(verdict.status().i18nKey()) + "\n" + formatGeoRttDetail(verdict, resolved.rttMinMs),
                                ChatUi.SAND)));
                sender.sendMessage(ChatUi.rail(lang.raw("trace.profile.rtt-label"), rttComp));
            } else {
                String suffix = verdict.status() == IpIntelClassifier.GeoRttStatus.CONSISTENT
                        ? lang.raw("trace.ip.rtt-consistent-suffix") : "";
                String hover = verdict.status() == IpIntelClassifier.GeoRttStatus.CONSISTENT
                        ? lang.format("trace.profile.rtt-consistent-hover",
                        "detail", formatGeoRttDetail(verdict, resolved.rttMinMs), "samples", resolved.rttSamples)
                        : lang.format("trace.profile.rtt-samples-hover", "samples", resolved.rttSamples);
                Component rttComp = Component.text(rttText + suffix,
                                verdict.status() == IpIntelClassifier.GeoRttStatus.CONSISTENT ? ChatUi.MINT : ChatUi.SAND)
                        .hoverEvent(HoverEvent.showText(Component.text(hover, ChatUi.SAND)));
                sender.sendMessage(ChatUi.rail(lang.raw("trace.profile.rtt-label"), rttComp));
            }
        }

        String asnTarget = !intel.asn().isEmpty() ? ("asn:" + intel.asn().toLowerCase(Locale.ROOT)) : ("ip:" + ip);
        sender.sendMessage(ChatUi.actions(
                ChatUi.pillSuggest(
                        lang.format("trace.ip.watch-asn-pill", "target", asnTarget),
                        ChatUi.GOLD,
                        "/trace watch add " + asnTarget + " alert " + lang.raw("trace.ip.default-watch-reason"),
                        lang.raw("trace.ip.watch-asn-hover")
                ),
                ChatUi.pillSuggest(
                        lang.raw("trace.ip.kick-ip-pill"),
                        ChatUi.CORAL,
                        "/trace watch add ip:" + ip + " kick " + lang.raw("trace.ip.default-kick-reason"),
                        lang.raw("trace.ip.kick-ip-hover")
                )
        ));
    }

    private void sendForensicsTailAsync(CommandSender sender, int count) {
        store.readLogTailAsync(count).thenAccept(lines -> {
            List<Component> out = new ArrayList<>();
            if (lines.isEmpty()) {
                out.add(Component.text("▸ ", ChatUi.MUTED).append(lang.text("trace.log.empty", ChatUi.MUTED)));
            } else {
                out.add(ChatUi.header(
                        "▋",
                        lang.raw("trace.log.header-title"),
                        lang.format("trace.log.header-subtitle", "count", lines.size())
                ));
                for (String l : lines) {
                    out.add(ChatUi.railText(trimText(l, 72), ChatUi.SAND));
                }
            }
            deliverLinesSync(sender, out);
        });
    }

    private void handleWatch(CommandSender sender, String[] args) {
        if (args.length < 2 || "list".equalsIgnoreCase(args[1])) {
            sender.sendMessage(ChatUi.header(
                    "▋",
                    lang.raw("trace.watch.header-title"),
                    lang.format("trace.watch.header-subtitle", "count", watchlist.size())
            ));
            if (watchlist.isEmpty()) {
                sender.sendMessage(ChatUi.railText(lang.raw("trace.watch.empty"), ChatUi.MUTED));
                return;
            }
            for (WatchRule r : watchlist.values()) {
                TextColor c = r.action == WatchAction.KICK ? ChatUi.CORAL
                        : (r.action == WatchAction.MUTE ? ChatUi.GOLD : ChatUi.CYAN);
                String actionLabel = lang.raw(r.action.i18nKey());
                sender.sendMessage(ChatUi.rail(
                        r.key,
                        actionLabel + (r.reason.isBlank() ? "" : " · " + trimText(r.reason, 28)),
                        c
                ));
            }
            return;
        }
        String op = args[1].toLowerCase(Locale.ROOT);
        if ("remove".equals(op) && args.length >= 3) {
            String key = args[2].toLowerCase(Locale.ROOT);
            WatchRule removed = watchlist.remove(key);
            if (removed == null) {
                sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                        .append(lang.text("trace.error.watch-not-found", ChatUi.SAND, "key", key)));
                return;
            }
            store.deleteWatchRuleAsync(key);
            sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                    .append(lang.text("trace.watch.removed", ChatUi.SAND, "key", key)));
            return;
        }
        if ("add".equals(op) && args.length >= 4) {
            String target = args[2].trim();
            WatchAction action = WatchAction.parse(args[3]);
            if (action == null) {
                sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                        .append(lang.text("trace.error.watch-invalid-action", ChatUi.SAND)));
                return;
            }
            String reason = args.length >= 5
                    ? String.join(" ", Arrays.copyOfRange(args, 4, args.length))
                    : lang.raw("trace.watch.default-reason");
            long now = System.currentTimeMillis();
            String key = target.contains(":") ? target.toLowerCase(Locale.ROOT) : ("nick:" + target.toLowerCase(Locale.ROOT));
            addWatchRuleInternal(key, action, reason, sender.getName(), now);
            sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                    .append(lang.text("trace.watch.added", ChatUi.SAND, "key", key, "action", lang.raw(action.i18nKey()))));
            return;
        }
        sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                .append(lang.text("trace.error.usage-watch", ChatUi.SAND)));
    }

    private void addWatchRuleInternal(String key, WatchAction action, String reason, String by, long at) {
        String norm = key.trim().toLowerCase(Locale.ROOT);
        WatchRule rule = new WatchRule(norm, action, reason != null ? reason : "", by != null ? by : "system", at);
        watchlist.put(norm, rule);
        store.saveWatchRuleAsync(new ForensicsStore.LoadedWatchRule(norm, action.name(), rule.reason, rule.addedBy, at));
    }

    private void handleExport(CommandSender sender, String[] args) {
        if (!canAccessAdmin(sender)) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("common.no-permission", ChatUi.SAND)));
            return;
        }
        if (args.length < 2) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.usage-export", ChatUi.SAND)));
            return;
        }
        Profile p = findProfileByName(args[1]);
        if (p == null) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("trace.error.profile-not-found", ChatUi.SAND, "player", args[1])));
            return;
        }
        DossierExporter.Format fmt = DossierExporter.Format.MARKDOWN;
        if (args.length >= 3) {
            String rawFmt = args[2].trim().toLowerCase(Locale.ROOT);
            if ("json".equals(rawFmt)) {
                fmt = DossierExporter.Format.JSON;
            } else if ("md".equals(rawFmt) || "markdown".equals(rawFmt)) {
                fmt = DossierExporter.Format.MARKDOWN;
            } else {
                sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                        .append(lang.text("trace.error.invalid-export-format", ChatUi.SAND, "format", args[2])));
                return;
            }
        }
        final String fmtLabel = fmt == DossierExporter.Format.JSON ? "JSON" : "Markdown";
        sender.sendMessage(Component.text("▸ ", ChatUi.GOLD)
                .append(lang.text("trace.export.started", ChatUi.SAND, "format", fmtLabel, "player", p.lastName)));

        exportDossierAsync(p.uuid, fmt).whenComplete((path, err) -> {
            if (err != null) {
                Throwable cause = err.getCause() != null ? err.getCause() : err;
                deliverLinesSync(sender, List.of(
                        Component.text("✖ ", ChatUi.CORAL)
                                .append(lang.text("trace.error.export-failed", ChatUi.SAND,
                                        "player", p.lastName,
                                        "error", cause.getMessage() != null ? cause.getMessage() : "I/O error"))
                ));
            } else {
                deliverLinesSync(sender, List.of(
                        Component.text("✔ ", ChatUi.MINT)
                                .append(lang.text("trace.export.success", ChatUi.SAND,
                                        "player", p.lastName,
                                        "format", fmtLabel,
                                        "file", exportDirectory + "/" + path.getFileName()))
                ));
            }
        });
    }

    private void handleReload(CommandSender sender) {
        if (!canAccessAdmin(sender)) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("common.no-permission", ChatUi.SAND)));
            return;
        }
        if (reloadCallback != null) {
            reloadCallback.run();
        } else {
            reloadConfig();
        }
        sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                .append(lang.text("trace.reload.success", ChatUi.SAND, "locale", lang.getLocale())));
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (!canAccessForensics(sender)) {
            return List.of();
        }
        if (args.length == 1) {
            String p = args[0].toLowerCase(Locale.ROOT);
            List<String> out = new ArrayList<>();
            for (String s : List.of(
                    "profile", "alts", "compare", "suspects", "search",
                    "link", "unlink", "ip", "recent", "log", "watch", "export", "reload", "help"
            )) {
                if (s.startsWith(p)) {
                    out.add(s);
                }
            }
            addMatchingOnlineNames(out, p);
            return out;
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        if (args.length == 2) {
            String p = args[1].toLowerCase(Locale.ROOT);
            if ("watch".equals(sub)) {
                return List.of("list", "add", "remove").stream().filter(s -> s.startsWith(p)).toList();
            }
            if ("search".equals(sub)) {
                return List.of("ip:", "subnet:", "asn:", "mod:", "brand:", "host:", "sens:", "hash:", "hs:", "city:", "rdns:")
                        .stream().filter(s -> s.startsWith(p)).toList();
            }
            if (Set.of("profile", "info", "alts", "compare", "cmp", "link", "unlink", "ip", "export").contains(sub)) {
                List<String> out = new ArrayList<>();
                addMatchingKnownNames(out, p);
                return out;
            }
        }
        if (args.length == 3) {
            String p = args[2].toLowerCase(Locale.ROOT);
            if ("watch".equals(sub) && "remove".equalsIgnoreCase(args[1])) {
                return watchlist.keySet().stream().filter(k -> k.startsWith(p)).toList();
            }
            if ("watch".equals(sub) && "add".equalsIgnoreCase(args[1])) {
                List<String> out = new ArrayList<>();
                for (String pref : List.of("nick:", "ip:", "subnet:", "asn:", "mod:", "hash:")) {
                    if (pref.startsWith(p)) {
                        out.add(pref);
                    }
                }
                addMatchingKnownNames(out, p);
                return out;
            }
            if ("alts".equals(sub) && "all".startsWith(p)) {
                return List.of("all");
            }
            if ("export".equals(sub)) {
                return List.of("md", "json").stream().filter(s -> s.startsWith(p)).toList();
            }
            if (Set.of("compare", "cmp", "link", "unlink").contains(sub)) {
                List<String> out = new ArrayList<>();
                addMatchingKnownNames(out, p);
                return out;
            }
        }
        if (args.length == 4 && "watch".equals(sub) && "add".equalsIgnoreCase(args[1])) {
            String p = args[3].toLowerCase(Locale.ROOT);
            return List.of("alert", "mute", "kick").stream().filter(s -> s.startsWith(p)).toList();
        }
        return List.of();
    }

    // =========================================================================
    // Converters & utilities
    // =========================================================================

    private void deliverLinesSync(CommandSender sender, List<Component> lines) {
        if (!plugin.isEnabled() || lines == null || lines.isEmpty()) {
            return;
        }
        Bukkit.getScheduler().runTask(plugin, () -> {
            for (Component c : lines) {
                sender.sendMessage(c);
            }
        });
    }

    private Profile findProfileByName(String name) {
        if (name == null || name.isBlank()) {
            return null;
        }
        Player online = Bukkit.getPlayerExact(name);
        if (online != null && profiles.containsKey(online.getUniqueId())) {
            return profiles.get(online.getUniqueId());
        }
        Profile best = null;
        for (Profile p : profiles.values()) {
            boolean matches = p.lastName.equalsIgnoreCase(name);
            if (!matches) {
                synchronized (p.names) {
                    for (String n : p.names) {
                        if (n.equalsIgnoreCase(name)) {
                            matches = true;
                            break;
                        }
                    }
                }
            }
            if (matches && (best == null || p.lastSeen > best.lastSeen)) {
                best = p;
            }
        }
        return best;
    }

    private void addMatchingOnlineNames(List<String> out, String prefix) {
        for (Player online : Bukkit.getOnlinePlayers()) {
            if (online.getName().toLowerCase(Locale.ROOT).startsWith(prefix)) {
                out.add(online.getName());
            }
        }
    }

    private void addMatchingKnownNames(List<String> out, String prefix) {
        Set<String> seen = new LinkedHashSet<>();
        for (Player online : Bukkit.getOnlinePlayers()) {
            if (online.getName().toLowerCase(Locale.ROOT).startsWith(prefix)) {
                seen.add(online.getName());
            }
        }
        for (Profile p : profiles.values()) {
            if (!p.lastName.isEmpty() && p.lastName.toLowerCase(Locale.ROOT).startsWith(prefix)) {
                seen.add(p.lastName);
                if (seen.size() >= 25) {
                    break;
                }
            }
        }
        out.addAll(seen);
    }

    private void recomputeBrandSpoofAndHash(Profile p, Collection<String> trueC2sChannels) {
        if (trueC2sChannels != null) {
            p.brandSpoofed = AltCorrelationEngine.isTrueC2sBrandSpoof(p.brand, trueC2sChannels);
        }
        p.fingerprintHash = computeFingerprintHash(p);
    }

    private static String computeFingerprintHash(Profile p) {
        List<String> mods = new ArrayList<>(snapshotSet(p.sessionMods.isEmpty() ? p.lifetimeMods : p.sessionMods));
        Collections.sort(mods);
        int sensBucket = p.sensModePct >= 0 ? (p.sensModePct / 2) * 2 : -1;
        String raw = String.join("|",
                p.brand.toLowerCase(Locale.ROOT),
                String.join(",", mods),
                String.valueOf(p.proto),
                p.locale.toLowerCase(Locale.ROOT),
                String.valueOf(p.viewDistance),
                String.valueOf(p.skinParts),
                p.mainHand,
                p.particleVisibility,
                String.valueOf(sensBucket),
                p.hostnameNorm
        );
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(12);
            for (int i = 0; i < 6; i++) {
                sb.append(String.format("%02x", digest[i]));
            }
            return sb.toString();
        } catch (Exception ex) {
            return Integer.toHexString(raw.hashCode());
        }
    }

    private static ForensicsStore.SessionRecord buildSessionRecord(Profile p, ActiveSession sess, long quitTs) {
        return new ForensicsStore.SessionRecord(
                0L,
                p.uuid,
                sess.ip,
                sess.joinTs,
                quitTs,
                sess.activeSeconds,
                p.brand,
                p.proto,
                p.hostnameRaw,
                snapshotSet(p.sessionMods),
                p.sensModePct,
                sess.sessionPackDlMs
        );
    }

    private static ForensicsStore.LoadedProfileRow toStoreRow(Profile p) {
        int[] hoursCopy;
        synchronized (p.activeHours) {
            hoursCopy = Arrays.copyOf(p.activeHours, 24);
        }
        List<String> namesCopy;
        synchronized (p.names) {
            namesCopy = new ArrayList<>(p.names);
        }
        return new ForensicsStore.LoadedProfileRow(
                p.uuid, p.lastName, namesCopy, p.firstSeen, p.lastSeen, p.joins, p.accountCreatedAt,
                p.lastIp, p.brand, p.brandSpoofed, p.proto, p.hostnameRaw, p.hostnameNorm,
                snapshotSet(p.sessionMods), snapshotSet(p.lifetimeMods),
                p.locale, p.viewDistance, p.skinParts, p.mainHand, p.particleVisibility,
                p.chatVisibility, p.chatColors, p.textFiltering, p.allowsListing,
                p.sensModePct, p.sensRaw, p.sensConf, p.sensSamples, p.sensHistory,
                p.firstPackDlMs, p.firstPackSha1, p.firstPackCachedTier,
                p.packAcceptMs, p.packDownloadMs, p.packApplyMs, p.lastPackLoadMs, p.minPackLoadMs,
                p.voiceInstalled, p.voiceConnected, p.voiceDisabled,
                p.loginStartUuid, hoursCopy, p.fingerprintHash,
                p.rttIp, p.rttMinMs, p.rttMedMs, p.rttJitterMs, p.rttSamples,
                p.handshakeSeq, p.handshakeSeqHash, p.loginBotFlags,
                new LinkedHashMap<>(p.ips)
        );
    }

    private static Profile fromStoreRow(ForensicsStore.LoadedProfileRow r) {
        Profile p = new Profile(r.uuid());
        p.lastName = r.lastName();
        p.names.addAll(r.names());
        p.firstSeen = r.firstSeen();
        p.lastSeen = r.lastSeen();
        p.joins = r.joins();
        p.accountCreatedAt = r.accountCreatedAt();
        p.lastIp = r.lastIp();
        p.brand = r.brand();
        p.brandSpoofed = r.brandSpoofed();
        p.proto = r.proto();
        p.hostnameRaw = r.hostnameRaw();
        p.hostnameNorm = r.hostnameNorm();
        addAllCapped(p.sessionMods, r.sessionMods(), AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE);
        addAllCapped(p.lifetimeMods, r.lifetimeMods(), AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE);
        p.locale = r.locale();
        p.viewDistance = r.viewDistance();
        p.skinParts = r.skinParts();
        p.mainHand = r.mainHand();
        p.particleVisibility = r.particleVis();
        p.chatVisibility = r.chatVis();
        p.chatColors = r.chatColors();
        p.textFiltering = r.textFiltering();
        p.allowsListing = r.allowsListing();
        p.sensModePct = r.sensModePct();
        p.sensRaw = r.sensRaw();
        p.sensConf = r.sensConf();
        p.sensSamples = r.sensSamples();
        p.sensHistory = r.sensHistory() != null ? r.sensHistory() : new int[0];
        p.firstPackDlMs = r.firstPackDlMs();
        p.firstPackSha1 = r.firstPackSha1();
        p.firstPackCachedTier = r.firstPackCachedTier();
        p.packAcceptMs = r.packAcceptMs();
        p.packDownloadMs = r.packDownloadMs();
        p.packApplyMs = r.packApplyMs();
        p.lastPackLoadMs = r.lastPackMs();
        p.minPackLoadMs = r.minPackMs();
        p.voiceInstalled = r.voiceInstalled();
        p.voiceConnected = r.voiceConnected();
        p.voiceDisabled = r.voiceDisabled();
        p.loginStartUuid = r.loginStartUuid();
        if (r.activeHours() != null && r.activeHours().length == 24) {
            System.arraycopy(r.activeHours(), 0, p.activeHours, 0, 24);
        }
        p.fingerprintHash = r.fingerprintHash();
        p.rttIp = r.rttIp();
        p.rttMinMs = r.rttMinMs();
        p.rttMedMs = r.rttMedMs();
        p.rttJitterMs = r.rttJitterMs();
        p.rttSamples = r.rttSamples();
        p.handshakeSeq = r.handshakeSeq();
        p.handshakeSeqHash = r.handshakeSeqHash();
        p.loginBotFlags = r.loginBotFlags();
        p.ips.putAll(r.ips());
        return p;
    }

    private void updateLoginBotFlags(Player player, Profile p, ActiveSession sess) {
        if (player == null || p == null || sess == null) {
            return;
        }
        Set<String> flags = parseCsvFlags(p.loginBotFlags);
        boolean bedrock = isBedrockClient(player.getUniqueId(), p.brand);
        if (bedrock) {
            flags.remove("NO_BRAND");
            flags.remove("NO_KNOWN_PACKS");
        } else {
            if (p.proto >= 763 && p.brand.isEmpty()) {
                flags.add("NO_BRAND");
            } else {
                flags.remove("NO_BRAND");
            }
            boolean hasKnownPacks = sess.sawKnownPacks || p.handshakeSeq.contains("KP");
            // SELECT_KNOWN_PACKS was introduced in MC 1.20.5 (protocol 766); never flag <766 or ViaVersion legacy clients
            if (p.proto >= 766 && sess.hasPreJoinBuf && !hasKnownPacks) {
                flags.add("NO_KNOWN_PACKS");
            } else {
                flags.remove("NO_KNOWN_PACKS");
            }
        }
        if (p.brandSpoofed) {
            flags.add("BRAND_SPOOF");
        } else {
            flags.remove("BRAND_SPOOF");
        }
        p.loginBotFlags = String.join(",", flags);

        if ((flags.contains("NO_BRAND") || flags.contains("NO_KNOWN_PACKS")) && !player.isOp()) {
            appendForensicsLog("BOT_HANDSHAKE_ANOMALY " + p.lastName
                    + " ip=" + p.lastIp + " proto=" + p.proto
                    + " hs=" + (p.handshakeSeq.isEmpty() ? "-" : p.handshakeSeq)
                    + " flags=" + p.loginBotFlags);
            if (flags.contains("NO_BRAND") && flags.contains("NO_KNOWN_PACKS") && p.joins <= 2) {
                String title = lang.raw("trace.alert.bot-handshake");
                String detail = lang.format("trace.alert.bot-handshake-detail",
                        "flags", p.loginBotFlags, "proto", p.proto);
                sendStaffAlert(title, p, detail, null);
                dispatchWebhook(
                        DiscordWebhookNotifier.AlertType.BOT_HANDSHAKE,
                        title,
                        p.lastName + " joined with an anomalous protocol handshake sequence.",
                        Map.of(
                                "Server", serverName,
                                "Player", p.lastName,
                                "IP", p.lastIp,
                                "Protocol", String.valueOf(p.proto),
                                "Handshake", p.handshakeSeq.isEmpty() ? "—" : p.handshakeSeq,
                                "Flags", p.loginBotFlags
                        ),
                        0xE67E22
                );
            }
        }
    }

    private static boolean isBedrockClient(UUID uuid, String brand) {
        if (uuid != null && uuid.getMostSignificantBits() == 0L) {
            return true;
        }
        if (brand != null && !brand.isEmpty()) {
            String low = brand.toLowerCase(Locale.ROOT);
            return low.contains("geyser") || low.contains("bedrock");
        }
        return false;
    }

    private static void addLoginBotFlag(Profile p, String flag) {
        if (p == null || flag == null || flag.isBlank()) {
            return;
        }
        Set<String> flags = parseCsvFlags(p.loginBotFlags);
        if (flags.size() < 12 && flags.add(flag.trim())) {
            p.loginBotFlags = String.join(",", flags);
        }
    }

    private static Set<String> parseCsvFlags(String raw) {
        Set<String> flags = new LinkedHashSet<>();
        if (raw != null && !raw.isBlank()) {
            for (String token : raw.split(",")) {
                String t = token.trim();
                if (!t.isEmpty()) {
                    flags.add(t);
                }
            }
        }
        return flags;
    }

    private void checkGeoRttMismatchIfReady(Player player, Profile p, ActiveSession sess) {
        if (!geoRttEnabled || player == null || p == null || sess == null || sess.rttMismatchAlerted) {
            return;
        }
        if (p.rttSamples < 5 || p.rttMinMs <= 0 || p.lastIp.isEmpty()) {
            return;
        }
        IpIntelClassifier.IpIntelRecord intel = ipIntelCache.get(p.lastIp);
        IpIntelClassifier classifier = this.ipClassifier;
        if (intel == null || !intel.hasGeoCoords() || classifier == null || !classifier.hasServerCoords()) {
            return;
        }
        IpIntelClassifier.GeoRttVerdict verdict = classifier.evaluateGeoRtt(
                intel, p.rttMinMs, p.rttMedMs, p.rttJitterMs, p.rttSamples
        );
        if (verdict.status().isMismatch()) {
            sess.rttMismatchAlerted = true;
            String detailLocalized = formatGeoRttDetail(verdict, p.rttMinMs);
            appendForensicsLog("GEO_RTT_MISMATCH " + p.lastName
                    + " ip=" + p.lastIp
                    + " status=" + verdict.status().name()
                    + " minMs=" + p.rttMinMs + " medMs=" + p.rttMedMs
                    + " jitter=" + p.rttJitterMs + " n=" + p.rttSamples
                    + " detail=" + verdict.detail());
            if (!player.isOp() && p.joins <= 3 && !intel.isSuspicious()) {
                String title = lang.raw("trace.alert.geo-rtt-mismatch");
                sendStaffAlert(title, p, detailLocalized, null);
                dispatchWebhook(
                        DiscordWebhookNotifier.AlertType.GEO_RTT_MISMATCH,
                        title,
                        p.lastName + " showed a physical GeoIP vs RTT inconsistency.",
                        Map.of(
                                "Server", serverName,
                                "Player", p.lastName,
                                "IP", p.lastIp,
                                "Location", intel.formatLocationRich(),
                                "RTT", "min " + p.rttMinMs + " / med " + p.rttMedMs + " ms (±" + Math.max(0, p.rttJitterMs) + ")",
                                "Status", verdict.status().name() + " · " + verdict.detail()
                        ),
                        0xE67E22
                );
            }
        }
    }

    private void recordSubnetSurge(String ip, UUID uuid, long now, Profile p) {
        String sub20 = IpIntelClassifier.subnet20(ip);
        if (sub20.isEmpty()) {
            return;
        }
        NetworkSurgeTracker.SurgeResult res = surgeTracker.recordSubnet20Hit(sub20, uuid, now);
        if (res.newlyTriggered()) {
            handleNetworkSurgeTriggered("SUBNET_SURGE", sub20, res.activeCount(), p);
        }
    }

    private void recordAsnSurge(String asn, UUID uuid, long now, Profile p) {
        String normAsn = AsnRules.normalizeAsn(asn);
        if (normAsn.isEmpty()) {
            return;
        }
        NetworkSurgeTracker.SurgeResult res = surgeTracker.recordAsnHit(normAsn, uuid, now);
        if (res.newlyTriggered()) {
            handleNetworkSurgeTriggered("ASN_SURGE", normAsn, res.activeCount(), p);
        }
    }

    private void handleNetworkSurgeTriggered(String logTag, String key, int count, Profile p) {
        String triggerName = p != null ? p.lastName : "unknown";
        String triggerIp = p != null ? p.lastIp : "";
        appendForensicsLog("ALERT " + logTag + " key=" + key
                + " freshCount=" + count + " windowMin=" + surgeWindowMinutes
                + " trigger=" + triggerName + " ip=" + triggerIp);
        plugin.getLogger().warning("[Forensics] " + logTag + " " + key
                + ": " + count + " fresh accounts in " + surgeWindowMinutes + " min (latest: " + triggerName + ")");
        if (p != null) {
            String title = "ASN_SURGE".equals(logTag)
                    ? lang.format("trace.alert.network-surge-asn", "key", key)
                    : lang.format("trace.alert.network-surge-subnet", "key", key);
            String detail = lang.format("trace.alert.network-surge-detail",
                    "count", count, "minutes", surgeWindowMinutes);
            sendStaffAlert(title, p, detail, null);
            dispatchWebhook(
                    DiscordWebhookNotifier.AlertType.NETWORK_SURGE,
                    title,
                    count + " unique fresh accounts joined from " + key + " within " + surgeWindowMinutes + " minutes.",
                    Map.of(
                            "Server", serverName,
                            "Network", key,
                            "Type", logTag,
                            "Fresh Accounts", String.valueOf(count),
                            "Latest Player", triggerName + (triggerIp.isEmpty() ? "" : " (" + triggerIp + ")")
                    ),
                    0xE74C3C
            );
        }
    }

    private String formatGeoRttDetail(IpIntelClassifier.GeoRttVerdict verdict, int minRttMs) {
        return switch (verdict.status()) {
            case IMPOSSIBLE_FAST -> lang.format("trace.geo-rtt.detail-impossible-fast",
                    "min", minRttMs, "dist", verdict.distanceKm(), "expMin", verdict.expectedMinMs());
            case HIGH_OVERHEAD -> lang.format("trace.geo-rtt.detail-high-overhead",
                    "min", minRttMs, "dist", verdict.distanceKm(), "expMax", verdict.expectedMaxDirectMs());
            case CONSISTENT -> lang.format("trace.geo-rtt.detail-consistent",
                    "dist", verdict.distanceKm(), "expMin", verdict.expectedMinMs(), "expMax", verdict.expectedMaxDirectMs());
            case UNKNOWN -> "";
        };
    }

    private static String shortSha256Hex(String input, int hexLen) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            int bytes = Math.min(digest.length, (hexLen + 1) / 2);
            StringBuilder sb = new StringBuilder(bytes * 2);
            for (int i = 0; i < bytes; i++) {
                sb.append(String.format(Locale.ROOT, "%02x", digest[i]));
            }
            return sb.length() > hexLen ? sb.substring(0, hexLen) : sb.toString();
        } catch (Exception ex) {
            String h = Integer.toHexString(input.hashCode());
            return h.length() > hexLen ? h.substring(0, hexLen) : h;
        }
    }

    private static Set<String> snapshotSet(Set<String> set) {
        synchronized (set) {
            return set.isEmpty() ? Set.of() : Collections.unmodifiableSet(new TreeSet<>(set));
        }
    }

    private static boolean sharesAnyElement(Set<String> a, Set<String> b) {
        if (a.isEmpty() || b.isEmpty()) {
            return false;
        }
        for (String x : a) {
            if (b.contains(x)) {
                return true;
            }
        }
        return false;
    }

    private static int countModeOccurrences(int[] hist, int mode) {
        if (hist == null || mode < 0) {
            return 0;
        }
        int cnt = 0;
        for (int v : hist) {
            if (Math.abs(v - mode) <= 1) {
                cnt++;
            }
        }
        return cnt;
    }

    private static TextColor colorForTier(AltCorrelationEngine.ConfidenceTier tier) {
        return switch (tier) {
            case CONFIRMED, HIGH -> ChatUi.CORAL;
            case MEDIUM -> ChatUi.GOLD;
            case WEAK -> ChatUi.SAND;
            case CO_ONLINE_SEPARATED -> ChatUi.MINT;
            case UNRELATED -> ChatUi.MUTED;
        };
    }

    private String formatCompactClient(Profile p) {
        String brand = p.brand.isEmpty() ? "?" : p.brand;
        int mods = snapshotSet(p.sessionMods.isEmpty() ? p.lifetimeMods : p.sessionMods).size();
        String sens = p.sensModePct >= 0 ? (" · " + p.sensModePct + "%") : "";
        return brand + " · p" + p.proto + " · " + mods + " mods" + sens;
    }

    private String formatTopReasonsShort(List<AltCorrelationEngine.EvidenceItem> pros, int max) {
        if (pros == null || pros.isEmpty()) {
            return lang.raw("trace.alert.default-reason");
        }
        List<AltCorrelationEngine.EvidenceItem> sorted = new ArrayList<>(pros);
        sorted.sort(Comparator.comparingInt(AltCorrelationEngine.EvidenceItem::points).reversed());
        List<String> parts = new ArrayList<>();
        for (int i = 0; i < Math.min(max, sorted.size()); i++) {
            AltCorrelationEngine.EvidenceItem e = sorted.get(i);
            parts.add(e.category() + " (+" + e.points() + ")");
        }
        return String.join(", ", parts);
    }

    private static String sanitizeRawHost(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String s = raw;
        int nul = s.indexOf('\0');
        if (nul >= 0) {
            s = s.substring(0, nul);
        }
        s = s.trim();
        return s.length() > 96 ? s.substring(0, 96) : s;
    }

    private static boolean isSensitiveCommand(String rawCmd) {
        if (rawCmd == null || rawCmd.isBlank()) {
            return false;
        }
        String trimmed = rawCmd.trim();
        String first = trimmed.split("\\s+", 2)[0];
        String label = first.startsWith("/") ? first.substring(1) : first;
        int colon = label.indexOf(':');
        if (colon >= 0) {
            label = label.substring(colon + 1);
        }
        return SENSITIVE_COMMANDS.contains(label.toLowerCase(Locale.ROOT));
    }

    public static String sanitizeCommandForLog(String rawCmd) {
        if (rawCmd == null || rawCmd.isBlank()) {
            return "";
        }
        String trimmed = rawCmd.trim();
        String[] parts = trimmed.split("\\s+", 2);
        String label = parts[0].startsWith("/") ? parts[0].substring(1) : parts[0];
        int colon = label.indexOf(':');
        if (colon >= 0) {
            label = label.substring(colon + 1);
        }
        if (SENSITIVE_COMMANDS.contains(label.toLowerCase(Locale.ROOT))) {
            return "/" + label + " <redacted>";
        }
        return trimText(trimmed, 180);
    }

    private static String decodeMcString(byte[] data) {
        if (data == null || data.length == 0) {
            return "";
        }
        try {
            int idx = 0;
            int len = 0;
            int shift = 0;
            while (idx < data.length && idx < 5) {
                byte b = data[idx++];
                len |= (b & 0x7F) << shift;
                if ((b & 0x80) == 0) {
                    break;
                }
                shift += 7;
            }
            if (len > 0 && idx + len <= data.length) {
                return new String(data, idx, len, StandardCharsets.UTF_8).trim();
            }
        } catch (Throwable ignored) {
        }
        return new String(data, StandardCharsets.UTF_8).replaceAll("^[\\x00-\\x1F]+", "").trim();
    }

    private static int encodeSkinParts(SkinParts sp) {
        int mask = 0;
        if (sp.hasCapeEnabled()) mask |= 1;
        if (sp.hasJacketEnabled()) mask |= 2;
        if (sp.hasLeftSleeveEnabled()) mask |= 4;
        if (sp.hasRightSleeveEnabled()) mask |= 8;
        if (sp.hasLeftPantsEnabled()) mask |= 16;
        if (sp.hasRightPantsEnabled()) mask |= 32;
        if (sp.hasHatsEnabled()) mask |= 64;
        return mask;
    }

    private static String safeIp(String raw) {
        return raw == null ? "" : IpIntelClassifier.normalizeIp(raw);
    }

    private static String trimText(String s, int maxLen) {
        if (s == null) {
            return "";
        }
        String clean = s.replace('\n', ' ').replace('\r', ' ').trim();
        return clean.length() <= maxLen ? clean : clean.substring(0, Math.max(0, maxLen - 1)) + "…";
    }

    private static boolean addAllCapped(Set<String> target, Collection<String> items, int maxSize) {
        if (target == null || items == null || items.isEmpty() || maxSize <= 0) {
            return false;
        }
        boolean changed = false;
        synchronized (target) {
            for (String s : items) {
                if (s == null || s.isEmpty()) {
                    continue;
                }
                if (target.size() >= maxSize) {
                    break;
                }
                if (target.add(s)) {
                    changed = true;
                }
            }
        }
        return changed;
    }

    private static <K, V> void putBounded(Map<K, V> map, K key, V value, int maxSize) {
        if (map.size() >= maxSize && !map.containsKey(key)) {
            var it = map.keySet().iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }
        map.put(key, value);
    }

    private static <K, V> void putBoundedIfAbsent(Map<K, V> map, K key, V value, int maxSize) {
        if (map.containsKey(key)) {
            return;
        }
        if (map.size() >= maxSize) {
            var it = map.keySet().iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }
        map.putIfAbsent(key, value);
    }
}
