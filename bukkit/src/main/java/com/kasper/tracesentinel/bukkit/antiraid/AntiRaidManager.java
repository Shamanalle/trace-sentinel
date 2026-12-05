package com.kasper.tracesentinel.bukkit.antiraid;

import com.kasper.tracesentinel.bukkit.i18n.LangManager;
import com.kasper.tracesentinel.bukkit.ui.ChatUi;
import com.kasper.tracesentinel.common.antiraid.AntiRaidCore;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import io.papermc.paper.event.player.AsyncChatEvent;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.Plugin;
import org.bukkit.scheduler.BukkitTask;

/**
 * Multi-layer TraceSentinel anti-raid and anti-spam defense:
 * 1) Automatic fail-closed {@code RAID_ACTIVE} pre-login gate with 5m/30s registration TTL cache,
 *    O(1) per-IP sliding-window flood guard, and wave auto-extension.
 * 2) Soft chat & command quarantine for freshly registered accounts (delay + movement check).
 * 3) Blocked symbol filter and homoglyph + random-tail cross-account spam detector.
 * 4) Staff command {@code /antiraid (status | on [min] | off | purge <prefix> [--force] | unflag | unblock)}.
 */
public final class AntiRaidManager implements Listener, CommandExecutor, TabCompleter {

    public static final String PERMISSION = "tracesentinel.antiraid";

    private static final long POSITIVE_REG_CACHE_TTL_MS = 5 * 60_000L;
    private static final long NEGATIVE_REG_CACHE_TTL_MS = 30_000L;
    private static final long RECENT_REG_RETENTION_MS = 30 * 60_000L;
    private static final long RECENT_BOT_WINDOW_MS = 15 * 60_000L;
    private static final long FLAGGED_BOT_TTL_MS = 24 * 3_600_000L;
    private static final long RAID_AUTO_EXTEND_REMAINING_MS = 2 * 60_000L;
    private static final long RAID_AUTO_EXTEND_STEP_MS = 3 * 60_000L;
    private static final long RAID_AUTO_EXTEND_MAX_MS = 30 * 60_000L;
    private static final int MAX_REG_CACHE_SIZE = 4096;
    private static final int MAX_ACTIVE_NEW_IPS = 2048;
    private static final int MAX_IP_COUNTERS = 2048;
    private static final int MAX_BLOCKED_RAID_IPS = 2048;
    private static final int MAX_FLAGGED_BOTS = 2048;
    private static final int MAX_CROSS_SPAM_KEYS = 500;
    private static final int MIN_PURGE_PREFIX_LEN = 3;

    private record RegistrationCacheEntry(boolean registered, long expiresAtMs) {}

    private final Plugin plugin;
    private final LangManager lang;
    private final AuthRegistrationChecker authChecker;
    private final ShadowMuteProvider shadowMuteProvider;
    private final RaidAlertSink alertSink;

    private volatile boolean enabled = true;
    private volatile long newIpWindowMillis = 15_000L;
    private volatile int newIpThreshold = 5;
    private volatile int perIpPreLoginThreshold = 6;
    private volatile long registerWindowMillis = 20_000L;
    private volatile int registerThreshold = 4;
    private volatile long raidDurationMillis = 10 * 60_000L;
    private volatile long newbieChatDelayMillis = 20_000L;
    private volatile double newbieMinMoveBlocks = 2.0;
    private volatile long chatCooldownMillis = 1500L;
    private volatile long crossSpamWindowMillis = 15_000L;
    private volatile int crossSpamMinLength = 20;
    private volatile int crossSpamThreshold = 3;
    private volatile List<String> blockedSymbols = AntiRaidCore.DEFAULT_BLOCKED_SYMBOLS;

    private volatile long raidStartedAtMillis = 0L;
    private volatile long raidUntilMillis = 0L;
    private volatile String raidReason = "";
    private final AtomicLong lastStaffAlertMillis = new AtomicLong(0L);
    private final AtomicLong recentRaidBlockedWindowStart = new AtomicLong(0L);
    private final AtomicLong recentRaidBlockedCount = new AtomicLong(0L);

    private final Map<String, RegistrationCacheEntry> registrationCache = new ConcurrentHashMap<>();
    private final Map<String, Long> activeNewIpTimestamps = new ConcurrentHashMap<>();
    private final Map<String, AntiRaidCore.IpWindowCounter> ipPreLoginCounters = new ConcurrentHashMap<>();
    private final Deque<Long> recentRegisterTimes = new ArrayDeque<>();
    private final Map<UUID, Long> recentRegistrations = new ConcurrentHashMap<>();
    private final Map<UUID, Location> registrationLocations = new ConcurrentHashMap<>();
    private final Set<UUID> movedEnough = ConcurrentHashMap.newKeySet();
    private final Map<UUID, Long> lastChatMillis = new ConcurrentHashMap<>();
    private final AntiRaidCore.CrossAccountSpamDetector crossSpamDetector =
            new AntiRaidCore.CrossAccountSpamDetector(MAX_CROSS_SPAM_KEYS);

    private final Set<String> blockedRaidIps = ConcurrentHashMap.newKeySet();
    private final Map<UUID, Long> flaggedBots = new ConcurrentHashMap<>();
    private final Map<UUID, String> flaggedBotNames = new ConcurrentHashMap<>();

    private final AtomicLong blockedPreLogins = new AtomicLong(0L);
    private final AtomicLong blockedChatMessages = new AtomicLong(0L);
    private final AtomicLong kickedBots = new AtomicLong(0L);

    private BukkitTask cleanupTask;

    public AntiRaidManager(
            Plugin plugin,
            LangManager lang,
            AuthRegistrationChecker authChecker,
            ShadowMuteProvider shadowMuteProvider,
            RaidAlertSink alertSink
    ) {
        this.plugin = plugin;
        this.lang = lang;
        this.authChecker = authChecker;
        this.shadowMuteProvider = shadowMuteProvider;
        this.alertSink = alertSink;
        reloadConfig();
    }

    public void start() {
        if (cleanupTask != null) {
            cleanupTask.cancel();
        }
        cleanupTask = Bukkit.getScheduler().runTaskTimerAsynchronously(
                plugin,
                this::pruneExpiredState,
                1200L,
                1200L
        );
    }

    public void reloadConfig() {
        FileConfiguration cfg = plugin.getConfig();
        this.enabled = cfg.getBoolean("anti-raid.enabled", true);
        this.newIpWindowMillis = Math.max(3, cfg.getInt("anti-raid.new-ip-window-seconds", 15)) * 1000L;
        this.newIpThreshold = Math.max(2, cfg.getInt("anti-raid.new-ip-threshold", 5));
        this.perIpPreLoginThreshold = Math.max(3, cfg.getInt("anti-raid.per-ip-prelogin-threshold", 6));
        this.registerWindowMillis = Math.max(3, cfg.getInt("anti-raid.register-window-seconds", 20)) * 1000L;
        this.registerThreshold = Math.max(2, cfg.getInt("anti-raid.register-threshold", 4));
        this.raidDurationMillis = Math.max(1, cfg.getInt("anti-raid.raid-duration-minutes", 10)) * 60_000L;
        this.newbieChatDelayMillis = Math.max(0, cfg.getInt("anti-raid.newbie-chat-delay-seconds", 20)) * 1000L;
        this.newbieMinMoveBlocks = Math.max(0.0, cfg.getDouble("anti-raid.newbie-min-move-blocks", 2.0));
        this.chatCooldownMillis = Math.max(0L, cfg.getLong("anti-raid.chat-cooldown-millis", 1500L));
        this.crossSpamWindowMillis = Math.max(3, cfg.getInt("anti-raid.cross-account-spam-window-seconds", 15)) * 1000L;
        this.crossSpamMinLength = Math.max(8, cfg.getInt("anti-raid.cross-account-spam-min-length", 20));
        this.crossSpamThreshold = Math.max(2, cfg.getInt("anti-raid.cross-account-spam-threshold", 3));
        List<String> syms = cfg.getStringList("anti-raid.blocked-symbols");
        if (syms == null || syms.isEmpty()) {
            this.blockedSymbols = AntiRaidCore.DEFAULT_BLOCKED_SYMBOLS;
        } else {
            List<String> merged = new ArrayList<>(syms);
            for (String def : AntiRaidCore.DEFAULT_BLOCKED_SYMBOLS) {
                if (!merged.contains(def)) {
                    merged.add(def);
                }
            }
            this.blockedSymbols = List.copyOf(merged);
        }
    }

    public void shutdown() {
        if (cleanupTask != null) {
            cleanupTask.cancel();
            cleanupTask = null;
        }
        registrationCache.clear();
        activeNewIpTimestamps.clear();
        ipPreLoginCounters.clear();
        synchronized (recentRegisterTimes) {
            recentRegisterTimes.clear();
        }
        recentRegistrations.clear();
        registrationLocations.clear();
        movedEnough.clear();
        lastChatMillis.clear();
        crossSpamDetector.clear();
        blockedRaidIps.clear();
        flaggedBots.clear();
        flaggedBotNames.clear();
    }

    public static String extractPlayerIp(Player player) {
        if (player == null) {
            return "";
        }
        InetSocketAddress addr = player.getAddress();
        if (addr == null) {
            return "";
        }
        InetAddress inet = addr.getAddress();
        String raw = inet != null ? inet.getHostAddress() : addr.getHostString();
        return IpIntelClassifier.normalizeIp(raw);
    }

    private void pruneExpiredState() {
        long now = System.currentTimeMillis();
        isRaidActive();

        registrationCache.entrySet().removeIf(e -> e.getValue() == null || now >= e.getValue().expiresAtMs());
        activeNewIpTimestamps.entrySet().removeIf(e -> e.getValue() == null || now - e.getValue() > newIpWindowMillis);
        ipPreLoginCounters.entrySet().removeIf(e -> e.getValue() == null || e.getValue().isExpired(now, newIpWindowMillis));

        for (Map.Entry<UUID, Long> e : recentRegistrations.entrySet()) {
            Long ts = e.getValue();
            if (ts == null || now - ts > RECENT_REG_RETENTION_MS) {
                UUID uid = e.getKey();
                recentRegistrations.remove(uid, ts);
                movedEnough.remove(uid);
                registrationLocations.remove(uid);
            }
        }

        for (Map.Entry<UUID, Long> e : flaggedBots.entrySet()) {
            Long exp = e.getValue();
            if (exp == null || now >= exp) {
                UUID uid = e.getKey();
                if (flaggedBots.remove(uid, exp)) {
                    flaggedBotNames.remove(uid);
                }
            }
        }

        long chatCutoff = Math.max(60_000L, chatCooldownMillis * 10L);
        lastChatMillis.entrySet().removeIf(e -> e.getValue() == null || now - e.getValue() > chatCutoff);

        crossSpamDetector.pruneExpired(now, crossSpamWindowMillis);
    }

    public boolean isRaidActive() {
        long until = raidUntilMillis;
        if (until <= 0L) {
            return false;
        }
        if (System.currentTimeMillis() >= until) {
            boolean expiredNow = false;
            synchronized (this) {
                if (raidUntilMillis > 0L && System.currentTimeMillis() >= raidUntilMillis) {
                    raidUntilMillis = 0L;
                    raidStartedAtMillis = 0L;
                    raidReason = "";
                    blockedRaidIps.clear();
                    recentRaidBlockedCount.set(0L);
                    expiredNow = true;
                }
            }
            if (expiredNow) {
                plugin.getLogger().info("[AntiRaid] Raid shield window expired; returning to standby.");
                notifySinkRaidState(false, "", 0L);
            }
            return false;
        }
        return true;
    }

    public long getRaidRemainingSeconds() {
        if (!isRaidActive()) {
            return 0L;
        }
        long remainingMs = raidUntilMillis - System.currentTimeMillis();
        return remainingMs > 0L ? (remainingMs + 999L) / 1000L : 0L;
    }

    public String getRaidReason() {
        return isRaidActive() ? raidReason : "";
    }

    public long getBlockedPreLogins() {
        return blockedPreLogins.get();
    }

    public long getBlockedChatMessages() {
        return blockedChatMessages.get();
    }

    public long getKickedBots() {
        return kickedBots.get();
    }

    public int getFlaggedBotCount() {
        return flaggedBots.size();
    }

    public int getBlockedRaidIpCount() {
        return blockedRaidIps.size();
    }

    public boolean isRecentlyRegistered(UUID uuid, long withinMillis) {
        if (uuid == null) {
            return false;
        }
        Long regAt = recentRegistrations.get(uuid);
        return regAt != null && (System.currentTimeMillis() - regAt) < withinMillis;
    }

    public boolean isFlaggedBot(UUID uuid) {
        if (uuid == null) {
            return false;
        }
        Long exp = flaggedBots.get(uuid);
        if (exp == null) {
            return false;
        }
        if (System.currentTimeMillis() >= exp) {
            if (flaggedBots.remove(uuid, exp)) {
                flaggedBotNames.remove(uuid);
            }
            return false;
        }
        return true;
    }

    public void markFlaggedBot(UUID uuid, String ip) {
        markFlaggedBot(uuid, null, ip);
    }

    public void markFlaggedBot(UUID uuid, String name, String ip) {
        long now = System.currentTimeMillis();
        if (uuid != null) {
            if (flaggedBots.size() >= MAX_FLAGGED_BOTS) {
                flaggedBots.entrySet().removeIf(e -> e.getValue() == null || now >= e.getValue());
            }
            if (flaggedBots.size() < MAX_FLAGGED_BOTS) {
                flaggedBots.put(uuid, now + FLAGGED_BOT_TTL_MS);
                if (name != null && !name.isBlank()) {
                    flaggedBotNames.put(uuid, name.trim());
                } else {
                    Player p = Bukkit.getPlayer(uuid);
                    if (p != null) {
                        flaggedBotNames.put(uuid, p.getName());
                    }
                }
            }
        }
        String normIp = IpIntelClassifier.normalizeIp(ip);
        if (!normIp.isEmpty() && isRaidActive()) {
            addBlockedRaidIp(normIp);
        }
    }

    private void addBlockedRaidIp(String ip) {
        String norm = IpIntelClassifier.normalizeIp(ip);
        if (norm.isEmpty()) {
            return;
        }
        if (blockedRaidIps.size() < MAX_BLOCKED_RAID_IPS) {
            blockedRaidIps.add(norm);
        }
    }

    public void activateRaid(String reason, long durationMillis) {
        long now = System.currentTimeMillis();
        boolean activatedNow;
        String activeReason;
        long durationMinutes;
        synchronized (this) {
            boolean wasActive = raidUntilMillis > now;
            if (!wasActive) {
                raidStartedAtMillis = now;
                recentRaidBlockedCount.set(0L);
                recentRaidBlockedWindowStart.set(now);
            }
            long targetUntil = now + Math.max(60_000L, durationMillis);
            if (targetUntil > raidUntilMillis) {
                raidUntilMillis = targetUntil;
            }
            if (reason != null && !reason.isBlank()) {
                raidReason = reason;
            }
            activatedNow = !wasActive;
            activeReason = raidReason;
            durationMinutes = Math.max(1L, (raidUntilMillis - now + 59_999L) / 60_000L);
        }
        if (activatedNow) {
            plugin.getLogger().warning("[AntiRaid] Raid shield activated: " + activeReason);
            notifyStaffRaidActivated(activeReason, durationMinutes);
            notifySinkRaidState(true, activeReason, durationMinutes);
        }
    }

    private void recordRaidWaveHitAndMaybeExtend(long now) {
        long winStart = recentRaidBlockedWindowStart.get();
        if (now - winStart > 30_000L) {
            if (recentRaidBlockedWindowStart.compareAndSet(winStart, now)) {
                recentRaidBlockedCount.set(1L);
            }
            return;
        }
        long hits = recentRaidBlockedCount.incrementAndGet();
        if (hits >= 3L) {
            long until = raidUntilMillis;
            long started = raidStartedAtMillis;
            if (until > now
                    && (until - now) < RAID_AUTO_EXTEND_REMAINING_MS
                    && (started <= 0L || (now - started) < RAID_AUTO_EXTEND_MAX_MS)) {
                synchronized (this) {
                    if (raidUntilMillis > now && (raidUntilMillis - now) < RAID_AUTO_EXTEND_REMAINING_MS) {
                        raidUntilMillis = Math.min(
                                now + RAID_AUTO_EXTEND_STEP_MS,
                                started > 0L ? started + RAID_AUTO_EXTEND_MAX_MS : now + RAID_AUTO_EXTEND_STEP_MS
                        );
                        recentRaidBlockedCount.set(0L);
                        recentRaidBlockedWindowStart.set(now);
                    }
                }
            }
        }
    }

    public void deactivateRaid() {
        boolean wasActive;
        synchronized (this) {
            wasActive = raidUntilMillis > System.currentTimeMillis();
            raidUntilMillis = 0L;
            raidStartedAtMillis = 0L;
            raidReason = "";
            blockedRaidIps.clear();
            activeNewIpTimestamps.clear();
            recentRaidBlockedCount.set(0L);
        }
        plugin.getLogger().info("[AntiRaid] Raid shield deactivated.");
        if (wasActive) {
            notifySinkRaidState(false, "", 0L);
        }
    }

    private void notifySinkRaidState(boolean active, String reason, long durationMinutes) {
        if (alertSink == null) {
            return;
        }
        try {
            alertSink.onRaidStateChanged(active, reason, durationMinutes);
        } catch (Throwable ignored) {
        }
    }

    private void notifySinkBotBlocked(String playerName, String ip, String reason) {
        if (alertSink == null) {
            return;
        }
        try {
            alertSink.onRaidBotBlocked(playerName != null ? playerName : "", ip != null ? ip : "", reason != null ? reason : "");
        } catch (Throwable ignored) {
        }
    }

    private boolean tryAcquireStaffAlertSlot(long cooldownMs) {
        long now = System.currentTimeMillis();
        long prev = lastStaffAlertMillis.get();
        if (now - prev < cooldownMs) {
            return false;
        }
        return lastStaffAlertMillis.compareAndSet(prev, now);
    }

    private void notifyStaffRaidActivated(String reason, long minutes) {
        if (!tryAcquireStaffAlertSlot(8_000L)) {
            return;
        }
        String displayReason = (reason != null && !reason.isBlank())
                ? reason
                : lang.raw("antiraid.reason.suspicious-activity");
        Runnable task = () -> {
            List<Component> lines = List.of(
                    ChatUi.header("⚠", lang.raw("antiraid.alert.raid-title"), lang.raw("antiraid.alert.raid-subtitle")),
                    ChatUi.rail(lang.raw("antiraid.alert.reason-label"), trimPreview(displayReason, 40), ChatUi.CORAL),
                    ChatUi.rail(
                            lang.raw("antiraid.alert.duration-label"),
                            lang.format("antiraid.alert.duration-value", "minutes", minutes),
                            ChatUi.SAND
                    ),
                    ChatUi.actions(
                            ChatUi.pillRun(
                                    lang.raw("antiraid.alert.status-pill"),
                                    ChatUi.CYAN,
                                    "/antiraid status",
                                    lang.raw("antiraid.alert.status-hover")
                            ),
                            ChatUi.pillRun(
                                    lang.raw("antiraid.alert.disable-pill"),
                                    ChatUi.MINT,
                                    "/antiraid off",
                                    lang.raw("antiraid.alert.disable-hover")
                            )
                    )
            );
            for (Player online : Bukkit.getOnlinePlayers()) {
                if (online.hasPermission(PERMISSION) || online.isOp()) {
                    for (Component line : lines) {
                        online.sendMessage(line);
                    }
                }
            }
        };
        if (Bukkit.isPrimaryThread()) {
            task.run();
        } else if (plugin.isEnabled()) {
            Bukkit.getScheduler().runTask(plugin, task);
        }
    }

    private void notifyStaffAlert(String title, String detail, String suggestCmd, boolean opOnly) {
        if (opOnly) {
            boolean anyOpOnline = false;
            for (Player online : Bukkit.getOnlinePlayers()) {
                if (online.isOp()) {
                    anyOpOnline = true;
                    break;
                }
            }
            if (!anyOpOnline) {
                return;
            }
        }
        if (!tryAcquireStaffAlertSlot(4_000L)) {
            return;
        }
        String lowerCmd = suggestCmd != null ? suggestCmd.toLowerCase(Locale.ROOT) : "";
        boolean opOnlySuggest = lowerCmd.startsWith("/trace") || lowerCmd.startsWith("/fp");
        Runnable task = () -> {
            Component msg = ChatUi.railText(
                    Component.text("⚠ ", ChatUi.CORAL)
                            .append(Component.text(title + " ", ChatUi.GOLD))
                            .append(Component.text("· ", ChatUi.RAIL))
                            .append(Component.text(trimPreview(detail, 34), ChatUi.SAND))
            );
            Component act = suggestCmd != null
                    ? ChatUi.actions(ChatUi.pillSuggest(
                    lang.raw("antiraid.alert.inspect-pill"),
                    ChatUi.CYAN,
                    suggestCmd,
                    lang.raw("antiraid.alert.inspect-hover")
            ))
                    : null;
            for (Player online : Bukkit.getOnlinePlayers()) {
                boolean isOp = online.isOp();
                if (opOnly ? isOp : (isOp || online.hasPermission(PERMISSION))) {
                    online.sendMessage(msg);
                    if (act != null && (!opOnlySuggest || isOp)) {
                        online.sendMessage(act);
                    }
                }
            }
        };
        if (Bukkit.isPrimaryThread()) {
            task.run();
        } else if (plugin.isEnabled()) {
            Bukkit.getScheduler().runTask(plugin, task);
        }
    }

    private boolean isPositivelyCachedRegistered(String name, long now) {
        if (name == null || name.isBlank()) {
            return false;
        }
        RegistrationCacheEntry entry = registrationCache.get(name.trim().toLowerCase(Locale.ROOT));
        return entry != null && entry.registered() && now < entry.expiresAtMs();
    }

    private boolean isAccountRegistered(String name, UUID uuid, boolean raidActive) {
        if (name == null || name.isBlank()) {
            return false;
        }
        String key = name.trim().toLowerCase(Locale.ROOT);
        long now = System.currentTimeMillis();
        RegistrationCacheEntry cached = registrationCache.get(key);
        if (cached != null && now < cached.expiresAtMs()) {
            return cached.registered();
        }
        if (authChecker == null) {
            return !raidActive;
        }
        try {
            boolean present = authChecker.isRegistered(name, uuid, raidActive);
            cacheRegistrationResult(key, present, now);
            return present;
        } catch (Throwable ex) {
            // Fail-closed during an active raid so backend pressure cannot open the gate to bots
            return !raidActive;
        }
    }

    private void cacheRegistrationResult(String lowerName, boolean registered, long now) {
        if (registrationCache.size() >= MAX_REG_CACHE_SIZE) {
            registrationCache.entrySet().removeIf(e -> e.getValue() == null || now >= e.getValue().expiresAtMs());
            if (registrationCache.size() >= MAX_REG_CACHE_SIZE) {
                Iterator<String> it = registrationCache.keySet().iterator();
                int removed = 0;
                while (it.hasNext() && removed < 512) {
                    it.next();
                    it.remove();
                    removed++;
                }
            }
        }
        long ttl = registered ? POSITIVE_REG_CACHE_TTL_MS : NEGATIVE_REG_CACHE_TTL_MS;
        registrationCache.put(lowerName, new RegistrationCacheEntry(registered, now + ttl));
    }

    private int recordPerIpPreLoginHit(String ip, long now) {
        if (ipPreLoginCounters.size() >= MAX_IP_COUNTERS) {
            ipPreLoginCounters.entrySet().removeIf(e -> e.getValue() == null || e.getValue().isExpired(now, newIpWindowMillis));
        }
        AntiRaidCore.IpWindowCounter counter = ipPreLoginCounters.computeIfAbsent(ip, k -> new AntiRaidCore.IpWindowCounter(now));
        return counter.incrementAndGet(now, newIpWindowMillis);
    }

    @EventHandler(priority = EventPriority.HIGH)
    public void onAsyncPreLogin(AsyncPlayerPreLoginEvent event) {
        if (!enabled || event.getLoginResult() != AsyncPlayerPreLoginEvent.Result.ALLOWED) {
            return;
        }
        InetAddress addr = event.getAddress();
        String ip = addr != null ? IpIntelClassifier.normalizeIp(addr.getHostAddress()) : "";
        String name = event.getName();
        UUID uuid = event.getUniqueId();
        long now = System.currentTimeMillis();

        if (isFlaggedBot(uuid)) {
            blockedPreLogins.incrementAndGet();
            notifySinkBotBlocked(name, ip, "flagged-bot");
            event.disallow(
                    AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                    ChatUi.disconnectScreen(
                            lang.raw("antiraid.disconnect.flagged-title"),
                            lang.raw("antiraid.disconnect.flagged-body")
                    )
            );
            return;
        }

        boolean raidNow = isRaidActive();
        // Fast cutoff for attacking IPs during an active raid without hitting the auth backend
        if (raidNow && !ip.isEmpty() && blockedRaidIps.contains(ip) && !isPositivelyCachedRegistered(name, now)) {
            blockedPreLogins.incrementAndGet();
            recordRaidWaveHitAndMaybeExtend(now);
            notifySinkBotBlocked(name, ip, "blocked-raid-ip");
            event.disallow(
                    AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                    ChatUi.disconnectScreen(
                            lang.raw("antiraid.disconnect.raid-ip-title"),
                            lang.raw("antiraid.disconnect.raid-ip-body")
                    )
            );
            return;
        }

        // O(1) per-IP flood guard before touching the auth backend
        if (!ip.isEmpty() && !isPositivelyCachedRegistered(name, now)) {
            int ipHits = recordPerIpPreLoginHit(ip, now);
            if (ipHits > perIpPreLoginThreshold * 2) {
                blockedPreLogins.incrementAndGet();
                if (raidNow) {
                    addBlockedRaidIp(ip);
                    recordRaidWaveHitAndMaybeExtend(now);
                }
                notifySinkBotBlocked(name, ip, "per-ip-flood");
                event.disallow(
                        AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        ChatUi.disconnectScreen(
                                lang.raw("antiraid.disconnect.flood-title"),
                                lang.raw("antiraid.disconnect.flood-body")
                        )
                );
                return;
            }
        }

        boolean registered = isAccountRegistered(name, uuid, raidNow);
        if (raidNow) {
            if (!registered || isRecentlyRegistered(uuid, RECENT_BOT_WINDOW_MS)) {
                if (!ip.isEmpty()) {
                    addBlockedRaidIp(ip);
                }
                blockedPreLogins.incrementAndGet();
                recordRaidWaveHitAndMaybeExtend(now);
                notifySinkBotBlocked(name, ip, "raid-active-gate");
                event.disallow(
                        AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        ChatUi.disconnectScreen(
                                lang.raw("antiraid.disconnect.raid-active-title"),
                                lang.raw("antiraid.disconnect.raid-active-body")
                        )
                );
            }
            return;
        }

        if (!registered && !ip.isEmpty()) {
            AntiRaidCore.IpWindowCounter counter = ipPreLoginCounters.get(ip);
            if (counter != null && counter.getCount(now, newIpWindowMillis) >= perIpPreLoginThreshold) {
                blockedPreLogins.incrementAndGet();
                notifySinkBotBlocked(name, ip, "new-account-ip-flood");
                event.disallow(
                        AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                        ChatUi.disconnectScreen(
                                lang.raw("antiraid.disconnect.new-ip-flood-title"),
                                lang.raw("antiraid.disconnect.new-ip-flood-body")
                        )
                );
                return;
            }

            if (activeNewIpTimestamps.size() >= MAX_ACTIVE_NEW_IPS) {
                activeNewIpTimestamps.entrySet().removeIf(e -> e.getValue() == null || now - e.getValue() > newIpWindowMillis);
            }
            activeNewIpTimestamps.put(ip, now);

            if (activeNewIpTimestamps.size() >= newIpThreshold) {
                activeNewIpTimestamps.entrySet().removeIf(e -> e.getValue() == null || now - e.getValue() > newIpWindowMillis);
                int uniqueIps = activeNewIpTimestamps.size();
                if (uniqueIps >= newIpThreshold) {
                    for (String raidIp : activeNewIpTimestamps.keySet()) {
                        addBlockedRaidIp(raidIp);
                    }
                    activateRaid(
                            lang.format(
                                    "antiraid.reason.new-ip-flood",
                                    "ips", uniqueIps,
                                    "seconds", newIpWindowMillis / 1000L
                            ),
                            raidDurationMillis
                    );
                    blockedPreLogins.incrementAndGet();
                    notifySinkBotBlocked(name, ip, "new-ip-wave");
                    event.disallow(
                            AsyncPlayerPreLoginEvent.Result.KICK_OTHER,
                            ChatUi.disconnectScreen(
                                    lang.raw("antiraid.disconnect.mass-raid-title"),
                                    lang.raw("antiraid.disconnect.mass-raid-body")
                            )
                    );
                }
            }
        }
    }

    /**
     * Called by the active authentication hook (AuthMe, nLogin, or Online-Mode first join)
     * whenever a new account completes registration.
     */
    public void onAccountRegistered(Player player) {
        if (player == null) {
            return;
        }
        UUID uuid = player.getUniqueId();
        long now = System.currentTimeMillis();
        cacheRegistrationResult(player.getName().toLowerCase(Locale.ROOT), true, now);
        recentRegistrations.put(uuid, now);
        movedEnough.remove(uuid);
        Runnable captureLoc = () -> {
            if (player.isOnline()) {
                registrationLocations.put(uuid, player.getLocation().clone());
            }
        };
        if (Bukkit.isPrimaryThread()) {
            captureLoc.run();
        } else if (plugin.isEnabled()) {
            Bukkit.getScheduler().runTask(plugin, captureLoc);
        }

        int regCount;
        synchronized (recentRegisterTimes) {
            recentRegisterTimes.addLast(now);
            while (!recentRegisterTimes.isEmpty() && now - recentRegisterTimes.peekFirst() > registerWindowMillis) {
                recentRegisterTimes.removeFirst();
            }
            regCount = recentRegisterTimes.size();
        }
        if (enabled && regCount >= registerThreshold) {
            String ip = extractPlayerIp(player);
            activateRaid(
                    lang.format(
                            "antiraid.reason.mass-register",
                            "count", regCount,
                            "seconds", registerWindowMillis / 1000L
                    ),
                    raidDurationMillis
            );
            if (!ip.isEmpty()) {
                addBlockedRaidIp(ip);
            }
        }
    }

    @EventHandler(priority = EventPriority.MONITOR, ignoreCancelled = true)
    public void onPlayerMove(PlayerMoveEvent event) {
        if (!enabled || newbieMinMoveBlocks <= 0.0) {
            return;
        }
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        if (!recentRegistrations.containsKey(uuid) || movedEnough.contains(uuid)) {
            return;
        }
        Location to = event.getTo();
        Location base = registrationLocations.get(uuid);
        if (to == null || base == null) {
            return;
        }
        if (base.getWorld() == null || !base.getWorld().equals(to.getWorld())) {
            movedEnough.add(uuid);
            return;
        }
        double dx = to.getX() - base.getX();
        double dz = to.getZ() - base.getZ();
        if ((dx * dx + dz * dz) >= (newbieMinMoveBlocks * newbieMinMoveBlocks)) {
            movedEnough.add(uuid);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onAsyncChat(AsyncChatEvent event) {
        Player player = event.getPlayer();
        String plain = PlainTextComponentSerializer.plainText().serialize(event.message());
        if (handleOutgoingTextGuard(player, "chat", plain, plain)) {
            event.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onCommandPreprocess(PlayerCommandPreprocessEvent event) {
        Player player = event.getPlayer();
        String raw = event.getMessage();
        if (raw == null || raw.isBlank() || !raw.startsWith("/")) {
            return;
        }
        String trimmed = raw.trim();
        int firstSpace = trimmed.indexOf(' ');
        String rawCmd = (firstSpace >= 0 ? trimmed.substring(1, firstSpace) : trimmed.substring(1)).toLowerCase(Locale.ROOT);
        int colon = rawCmd.lastIndexOf(':');
        String cmd = colon >= 0 ? rawCmd.substring(colon + 1) : rawCmd;
        if (!AntiRaidCore.MONITORED_CHAT_COMMANDS.contains(cmd)) {
            return;
        }
        String argsPart = firstSpace >= 0 ? trimmed.substring(firstSpace + 1).trim() : "";
        String body = AntiRaidCore.extractCommandMessageBody(cmd, argsPart);
        if (handleOutgoingTextGuard(player, "/" + cmd, trimmed, body)) {
            event.setCancelled(true);
        }
    }

    private boolean handleOutgoingTextGuard(Player player, String channelOrCmd, String rawForLog, String messageBody) {
        UUID uuid = player.getUniqueId();

        if (shadowMuteProvider != null && shadowMuteProvider.isShadowMuted(uuid)) {
            blockedChatMessages.incrementAndGet();
            shadowMuteProvider.logShadowMutedChat(player, channelOrCmd, rawForLog);
            plugin.getLogger().info("[Forensics] Shadow-muted (" + channelOrCmd + ") " + player.getName() + ": " + rawForLog);
            notifyStaffAlert(
                    lang.format("antiraid.alert.shadow-mute-title", "player", player.getName()),
                    channelOrCmd + " · " + trimPreview(rawForLog, 30),
                    "/trace profile " + player.getName(),
                    true
            );
            return true;
        }

        if (!enabled || player.hasPermission(PERMISSION) || player.isOp()) {
            return false;
        }

        String textToInspect = messageBody != null ? messageBody : "";

        // 1. Hard filter for blocked raid symbols
        if (AntiRaidCore.containsBlockedSymbol(textToInspect, blockedSymbols)
                || AntiRaidCore.containsBlockedSymbol(rawForLog, blockedSymbols)) {
            blockedChatMessages.incrementAndGet();
            String ip = extractPlayerIp(player);
            if (isRecentlyRegistered(uuid, RECENT_BOT_WINDOW_MS)) {
                punishBotAccount(player, ip, lang.raw("antiraid.reason.blocked-symbol-raid"));
            } else {
                player.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                        .append(lang.text("antiraid.chat.blocked-symbol", ChatUi.SAND)));
                notifyStaffAlert(
                        lang.format("antiraid.alert.blocked-symbol-title", "player", player.getName()),
                        channelOrCmd + " · " + trimPreview(rawForLog, 30),
                        "/trace profile " + player.getName(),
                        false
                );
            }
            return true;
        }

        // 2. Soft chat quarantine for freshly registered accounts
        Long regAt = recentRegistrations.get(uuid);
        if (regAt != null) {
            long sinceReg = System.currentTimeMillis() - regAt;
            boolean needWait = sinceReg < newbieChatDelayMillis;
            boolean needMove = newbieMinMoveBlocks > 0.0 && !movedEnough.contains(uuid) && sinceReg < 120_000L;
            if (needWait || needMove) {
                blockedChatMessages.incrementAndGet();
                long waitSec = Math.max(1L, (newbieChatDelayMillis - sinceReg + 999L) / 1000L);
                String hint;
                if (needMove && needWait) {
                    hint = lang.format("antiraid.chat.newbie-move-and-wait", "seconds", waitSec);
                } else if (needMove) {
                    hint = lang.raw("antiraid.chat.newbie-move-only");
                } else {
                    hint = lang.format("antiraid.chat.newbie-wait-only", "seconds", waitSec);
                }
                player.sendMessage(Component.text("▸ ", ChatUi.GOLD).append(Component.text(hint, ChatUi.SAND)));
                return true;
            }
        }

        // 3. Light chat & chat-command cooldown
        long now = System.currentTimeMillis();
        if (chatCooldownMillis > 0L) {
            Long prev = lastChatMillis.get(uuid);
            if (prev != null && (now - prev) < chatCooldownMillis) {
                blockedChatMessages.incrementAndGet();
                player.sendMessage(Component.text("▸ ", ChatUi.GOLD)
                        .append(lang.text("antiraid.chat.cooldown", ChatUi.SAND)));
                return true;
            }
            lastChatMillis.put(uuid, now);
        }

        // 4. Cross-account spam detector (homoglyphs + random-tail prefix shingle)
        if (!textToInspect.isEmpty()) {
            return checkCrossAccountSpam(player, textToInspect, now);
        }
        return false;
    }

    private boolean checkCrossAccountSpam(Player player, String text, long now) {
        UUID uuid = player.getUniqueId();
        String ip = extractPlayerIp(player);
        AntiRaidCore.SpamVerdict verdict = crossSpamDetector.inspectAndRecord(
                uuid,
                player.getName(),
                ip,
                text,
                now,
                crossSpamWindowMillis,
                crossSpamMinLength,
                crossSpamThreshold,
                u -> isRecentlyRegistered(u, RECENT_BOT_WINDOW_MS)
        );
        if (!verdict.triggered()) {
            return false;
        }
        blockedChatMessages.incrementAndGet();
        activateRaid(
                lang.format("antiraid.reason.cross-spam", "count", verdict.distinctSenders()),
                raidDurationMillis
        );
        String massSpamReason = lang.raw("antiraid.reason.mass-spam-raid");
        for (AntiRaidCore.SpamHit hit : verdict.hits()) {
            if (isRecentlyRegistered(hit.uuid(), RECENT_BOT_WINDOW_MS)) {
                Player online = Bukkit.getPlayer(hit.uuid());
                if (online != null && online.isOnline()) {
                    punishBotAccount(online, hit.ip(), massSpamReason);
                } else {
                    markFlaggedBot(hit.uuid(), hit.name(), hit.ip());
                }
            }
        }
        return true;
    }

    private void punishBotAccount(Player player, String ip, String reason) {
        UUID uuid = player.getUniqueId();
        activateRaid(reason + " (" + player.getName() + ")", raidDurationMillis);
        markFlaggedBot(uuid, player.getName(), ip);
        kickedBots.incrementAndGet();
        notifySinkBotBlocked(player.getName(), ip, reason);

        Runnable kickTask = () -> {
            if (player.isOnline()) {
                player.kick(ChatUi.disconnectScreen(
                        lang.raw("antiraid.disconnect.spam-kick-title"),
                        lang.raw("antiraid.disconnect.spam-kick-body")
                ));
            }
        };
        if (Bukkit.isPrimaryThread()) {
            kickTask.run();
        } else if (plugin.isEnabled()) {
            Bukkit.getScheduler().runTask(plugin, kickTask);
        }
    }

    @EventHandler(priority = EventPriority.MONITOR)
    public void onPlayerQuit(PlayerQuitEvent event) {
        UUID uuid = event.getPlayer().getUniqueId();
        registrationLocations.remove(uuid);
        lastChatMillis.remove(uuid);
    }

    private static String trimPreview(String text, int maxLen) {
        if (text == null) {
            return "";
        }
        String clean = text.replace('\n', ' ').replace('\r', ' ').trim();
        return clean.length() <= maxLen ? clean : clean.substring(0, maxLen) + "...";
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!sender.hasPermission(PERMISSION) && !sender.isOp()) {
            sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                    .append(lang.text("antiraid.no-permission", ChatUi.SAND)));
            return true;
        }
        if (args.length == 0 || "status".equalsIgnoreCase(args[0])) {
            sendStatus(sender);
            return true;
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "on" -> {
                int mins = 10;
                if (args.length >= 2) {
                    try {
                        mins = Math.max(1, Math.min(180, Integer.parseInt(args[1])));
                    } catch (NumberFormatException ignored) {
                        sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                                .append(lang.text("antiraid.cmd.invalid-minutes", ChatUi.SAND)));
                        return true;
                    }
                }
                activateRaid(
                        lang.format("antiraid.reason.manual-on", "sender", sender.getName()),
                        mins * 60_000L
                );
                sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                        .append(lang.text("antiraid.cmd.enabled", ChatUi.SAND, "minutes", mins)));
                return true;
            }
            case "off" -> {
                deactivateRaid();
                sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                        .append(lang.text("antiraid.cmd.disabled", ChatUi.SAND)));
                return true;
            }
            case "purge" -> {
                if (args.length < 2 || args[1].isBlank()) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("antiraid.cmd.purge-usage", ChatUi.SAND)));
                    return true;
                }
                String rawPrefix = args[1].trim();
                boolean force = args.length >= 3 && "--force".equalsIgnoreCase(args[2]);
                if (rawPrefix.length() < MIN_PURGE_PREFIX_LEN && !force) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("antiraid.cmd.purge-short-prefix", ChatUi.SAND, "min", MIN_PURGE_PREFIX_LEN)));
                    return true;
                }
                String prefix = rawPrefix.toLowerCase(Locale.ROOT);
                activateRaid(lang.format("antiraid.reason.prefix-purge", "prefix", rawPrefix), raidDurationMillis);
                int kicked = 0;
                Component kickScreen = ChatUi.disconnectScreen(
                        lang.raw("antiraid.disconnect.purge-kick-title"),
                        lang.raw("antiraid.disconnect.purge-kick-body")
                );
                for (Player target : new ArrayList<>(Bukkit.getOnlinePlayers())) {
                    if (target.hasPermission(PERMISSION) || target.isOp()) {
                        continue;
                    }
                    if (target.getName().toLowerCase(Locale.ROOT).startsWith(prefix)) {
                        String ip = extractPlayerIp(target);
                        markFlaggedBot(target.getUniqueId(), target.getName(), ip);
                        notifySinkBotBlocked(target.getName(), ip, "prefix-purge:" + rawPrefix);
                        target.kick(kickScreen);
                        kicked++;
                    }
                }
                kickedBots.addAndGet(kicked);
                sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                        .append(lang.text("antiraid.cmd.purge-done", ChatUi.SAND, "prefix", rawPrefix, "count", kicked)));
                return true;
            }
            case "unflag" -> {
                if (args.length < 2 || args[1].isBlank()) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("antiraid.cmd.unflag-usage", ChatUi.SAND)));
                    return true;
                }
                String target = args[1].trim();
                if ("all".equalsIgnoreCase(target)) {
                    int count = flaggedBots.size();
                    flaggedBots.clear();
                    flaggedBotNames.clear();
                    sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                            .append(lang.text("antiraid.cmd.unflag-all", ChatUi.SAND, "count", count)));
                    return true;
                }
                int removed = unflagTarget(target);
                if (removed > 0) {
                    sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                            .append(lang.text("antiraid.cmd.unflag-one", ChatUi.SAND, "target", target)));
                } else {
                    sender.sendMessage(Component.text("▸ ", ChatUi.GOLD)
                            .append(lang.text("antiraid.cmd.unflag-not-found", ChatUi.SAND, "target", target)));
                }
                return true;
            }
            case "unblock" -> {
                if (args.length < 2 || args[1].isBlank()) {
                    sender.sendMessage(Component.text("✖ ", ChatUi.CORAL)
                            .append(lang.text("antiraid.cmd.unblock-usage", ChatUi.SAND)));
                    return true;
                }
                String target = args[1].trim();
                if ("all".equalsIgnoreCase(target)) {
                    int count = blockedRaidIps.size();
                    blockedRaidIps.clear();
                    ipPreLoginCounters.clear();
                    sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                            .append(lang.text("antiraid.cmd.unblock-all", ChatUi.SAND, "count", count)));
                    return true;
                }
                String normalized = IpIntelClassifier.normalizeIp(target);
                String lookupKey = normalized.isEmpty() ? target : normalized;
                boolean removedBlock = blockedRaidIps.remove(lookupKey) || blockedRaidIps.remove(target);
                boolean removedCounter = ipPreLoginCounters.remove(lookupKey) != null
                        || ipPreLoginCounters.remove(target) != null;
                activeNewIpTimestamps.remove(lookupKey);
                activeNewIpTimestamps.remove(target);
                if (removedBlock || removedCounter) {
                    sender.sendMessage(Component.text("✔ ", ChatUi.MINT)
                            .append(lang.text("antiraid.cmd.unblock-one", ChatUi.SAND, "target", lookupKey)));
                } else {
                    sender.sendMessage(Component.text("▸ ", ChatUi.GOLD)
                            .append(lang.text("antiraid.cmd.unblock-not-found", ChatUi.SAND, "target", lookupKey)));
                }
                return true;
            }
            default -> {
                String hoverPrefix = lang.raw("common.hover-suggest");
                sender.sendMessage(ChatUi.header("▋", lang.raw("antiraid.help.header-title"), "/antiraid"));
                sender.sendMessage(ChatUi.helpLine("/antiraid status", lang.raw("antiraid.help.status"), hoverPrefix));
                sender.sendMessage(ChatUi.helpLine("/antiraid on [min]", lang.raw("antiraid.help.on"), hoverPrefix));
                sender.sendMessage(ChatUi.helpLine("/antiraid off", lang.raw("antiraid.help.off"), hoverPrefix));
                sender.sendMessage(ChatUi.helpLine("/antiraid purge <prefix>", lang.raw("antiraid.help.purge"), hoverPrefix));
                sender.sendMessage(ChatUi.helpLine("/antiraid unflag <player|all>", lang.raw("antiraid.help.unflag"), hoverPrefix));
                sender.sendMessage(ChatUi.helpLine("/antiraid unblock <ip|all>", lang.raw("antiraid.help.unblock"), hoverPrefix));
                return true;
            }
        }
    }

    private int unflagTarget(String target) {
        int removed = 0;
        try {
            UUID parsed = UUID.fromString(target);
            if (flaggedBots.remove(parsed) != null) {
                flaggedBotNames.remove(parsed);
                removed++;
            }
            return removed;
        } catch (IllegalArgumentException ignored) {
        }
        String lower = target.toLowerCase(Locale.ROOT);
        for (UUID uid : new ArrayList<>(flaggedBotNames.keySet())) {
            String stored = flaggedBotNames.get(uid);
            if (stored != null && stored.toLowerCase(Locale.ROOT).equals(lower)) {
                if (flaggedBots.remove(uid) != null) {
                    removed++;
                }
                flaggedBotNames.remove(uid);
            }
        }
        UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + target).getBytes(StandardCharsets.UTF_8));
        if (flaggedBots.remove(offlineUuid) != null) {
            flaggedBotNames.remove(offlineUuid);
            removed++;
        }
        OfflinePlayer cached = Bukkit.getOfflinePlayerIfCached(target);
        if (cached != null && flaggedBots.remove(cached.getUniqueId()) != null) {
            flaggedBotNames.remove(cached.getUniqueId());
            removed++;
        }
        Player online = Bukkit.getPlayerExact(target);
        if (online != null && flaggedBots.remove(online.getUniqueId()) != null) {
            flaggedBotNames.remove(online.getUniqueId());
            removed++;
        }
        return removed;
    }

    private void sendStatus(CommandSender sender) {
        boolean active = isRaidActive();
        long remMin = active ? Math.max(1L, (raidUntilMillis - System.currentTimeMillis() + 59_999L) / 60_000L) : 0L;
        sender.sendMessage(ChatUi.header(
                "▋",
                lang.raw("antiraid.status.header-title"),
                enabled ? lang.raw("antiraid.status.enabled") : lang.raw("antiraid.status.disabled")
        ));
        sender.sendMessage(ChatUi.rail(
                lang.raw("antiraid.status.mode-label"),
                active
                        ? lang.format("antiraid.status.mode-active", "minutes", remMin)
                        : lang.raw("antiraid.status.mode-standby"),
                active ? ChatUi.CORAL : ChatUi.MINT
        ));
        if (active && !raidReason.isBlank()) {
            sender.sendMessage(ChatUi.rail(
                    lang.raw("antiraid.status.reason-label"),
                    trimPreview(raidReason, 40),
                    ChatUi.SAND
            ));
        }
        sender.sendMessage(ChatUi.rail(
                lang.raw("antiraid.status.blocked-logins-label"),
                String.valueOf(blockedPreLogins.get()),
                ChatUi.GOLD
        ));
        sender.sendMessage(ChatUi.rail(
                lang.raw("antiraid.status.blocked-chat-label"),
                String.valueOf(blockedChatMessages.get()),
                ChatUi.GOLD
        ));
        sender.sendMessage(ChatUi.rail(
                lang.raw("antiraid.status.kicked-bots-label"),
                String.valueOf(kickedBots.get()),
                ChatUi.GOLD
        ));
        sender.sendMessage(ChatUi.rail(
                lang.raw("antiraid.status.flags-ips-label"),
                lang.format(
                        "antiraid.status.flags-ips-value",
                        "flags", flaggedBots.size(),
                        "ips", blockedRaidIps.size()
                ),
                ChatUi.CYAN
        ));
        sender.sendMessage(ChatUi.actions(
                active
                        ? ChatUi.pillRun(
                        lang.raw("antiraid.status.off-pill"),
                        ChatUi.MINT,
                        "/antiraid off",
                        lang.raw("antiraid.status.off-hover")
                )
                        : ChatUi.pillRun(
                        lang.raw("antiraid.status.on-pill"),
                        ChatUi.CORAL,
                        "/antiraid on 10",
                        lang.raw("antiraid.status.on-hover")
                ),
                ChatUi.pillSuggest(
                        lang.raw("antiraid.status.purge-pill"),
                        ChatUi.GOLD,
                        "/antiraid purge ",
                        lang.raw("antiraid.status.purge-hover")
                )
        ));
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (!sender.hasPermission(PERMISSION) && !sender.isOp()) {
            return List.of();
        }
        if (args.length == 1) {
            String p = args[0].toLowerCase(Locale.ROOT);
            List<String> out = new ArrayList<>();
            for (String s : List.of("status", "on", "off", "purge", "unflag", "unblock")) {
                if (s.startsWith(p)) {
                    out.add(s);
                }
            }
            return out;
        }
        if (args.length == 2) {
            String sub = args[0].toLowerCase(Locale.ROOT);
            String p = args[1].toLowerCase(Locale.ROOT);
            if ("on".equals(sub)) {
                return List.of("5", "10", "30", "60").stream().filter(s -> s.startsWith(p)).toList();
            }
            if ("unflag".equals(sub)) {
                List<String> out = new ArrayList<>();
                if ("all".startsWith(p)) {
                    out.add("all");
                }
                for (String n : flaggedBotNames.values()) {
                    if (n != null && n.toLowerCase(Locale.ROOT).startsWith(p) && !out.contains(n)) {
                        out.add(n);
                    }
                }
                return out;
            }
            if ("unblock".equals(sub)) {
                List<String> out = new ArrayList<>();
                if ("all".startsWith(p)) {
                    out.add("all");
                }
                for (String ip : blockedRaidIps) {
                    if (ip != null && ip.startsWith(p)) {
                        out.add(ip);
                    }
                }
                return out;
            }
        }
        if (args.length == 3 && "purge".equalsIgnoreCase(args[0])) {
            return "--force".startsWith(args[2].toLowerCase(Locale.ROOT)) ? List.of("--force") : List.of();
        }
        return List.of();
    }
}
