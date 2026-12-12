package com.kasper.tracesentinel.common.correlation;

import com.kasper.tracesentinel.common.biometrics.MouseSensitivityAnalyzer;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Pure mathematical alt correlation and connected-component clustering engine.
 *
 * <p>Architectural properties:
 * <ul>
 *   <li>Zero Bukkit/Paper dependencies — 100% verifiable via headless JUnit 5 tests.</li>
 *   <li>Information-theoretic Inverse Document Frequency (IDF) rarity weighting: universal defaults
 *       ({@code fabric}, default/dominant locale, {@code skin=0x7F}, {@code RIGHT}, {@code ALL},
 *       {@code sens=100%}, boilerplate server channels) yield 0 or minimal points to eliminate false alarms.</li>
 *   <li>Three strict anti-false-positive counter-signals:
 *     <ol>
 *       <li>{@code CO-ONLINE} (simultaneous active play &gt;= 60s or &gt;= 3 episodes -&gt; -45 and hard 45% cap
 *           unless backed by a deterministic hard link);</li>
 *       <li>{@code MOBILE_CGNAT} / {@code VPN_HOSTING} IP discount (+12/+10 instead of +42, plus log2 decay
 *           when &gt;= 4 accounts share the IP);</li>
 *       <li>{@code RESIDENTIAL} geo/ISP contradiction (-20 different country, -12 different city &amp; ISP
 *           on clean residential ISPs, automatically disabled when either side uses VPN/hosting/mobile).</li>
 *     </ol>
 *   </li>
 *   <li>Connected-component BFS clustering across edges &gt;= {@link #CLUSTER_EDGE_THRESHOLD} (75%).</li>
 * </ul>
 */
public final class AltCorrelationEngine {

    public static final int MAX_CHANNELS_PER_PROFILE = 256;
    public static final int MAX_CHANNEL_NAME_LEN = 96;
    public static final int CLUSTER_EDGE_THRESHOLD = 75;
    public static final int MAX_CLUSTER_SIZE = 32;

    /** Vanilla, loader, proxy, and server-injected namespaces that carry no modpack uniqueness. */
    private static final Set<String> BOILERPLATE_NAMESPACES = Set.of(
            "minecraft",
            "vv",
            "voicechat",
            "fabric",
            "fabric-menu-api-v1",
            "fabric-screen-handler-api-v1",
            "fabric-networking-api-v1",
            "fabric-registry-sync-v0",
            "fabric-lifecycle-events-v1",
            "fabric-resource-loader-v0",
            "fabric-command-api-v2",
            "fabric-api",
            "forge",
            "fml",
            "neoforge",
            "c",
            "bungeecord",
            "velocity"
    );

    public enum StaffRelation {
        NONE,
        SAME_PERSON,
        DIFFERENT_PEOPLE;

        public static StaffRelation parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return NONE;
            }
            try {
                return StaffRelation.valueOf(raw.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ex) {
                return NONE;
            }
        }
    }

    public enum ConfidenceTier {
        CONFIRMED("tier.confirmed", "Confirmed Alt", "Подтверждённый твинк"),
        HIGH("tier.high", "High Probability", "Высокая вероятность"),
        MEDIUM("tier.medium", "Medium Probability", "Средняя вероятность"),
        WEAK("tier.weak", "Weak Match", "Слабое совпадение"),
        UNRELATED("tier.unrelated", "Unrelated", "Не связаны"),
        CO_ONLINE_SEPARATED("tier.co-online-separated", "Co-Online (Different People)", "Совместная игра (разные люди)");

        private final String i18nKey;
        private final String labelEn;
        private final String labelRu;

        ConfidenceTier(String i18nKey, String labelEn, String labelRu) {
            this.i18nKey = i18nKey;
            this.labelEn = labelEn;
            this.labelRu = labelRu;
        }

        public String i18nKey() {
            return i18nKey;
        }

        public String labelEn() {
            return labelEn;
        }

        public String labelRu() {
            return labelRu;
        }
    }

    public record IpUsage(long firstSeen, long lastSeen, int hits) {
    }

    public record PairTemporalStats(
            long activeCoOnlineSec,
            int coOnlineEpisodes,
            int handoffCount,
            long minHandoffGapMs,
            int fastHandoffCount
    ) {
        public static final PairTemporalStats EMPTY = new PairTemporalStats(0L, 0, 0, Long.MAX_VALUE, 0);
    }

    public record EvidenceItem(String code, String category, String detail, int points) {
    }

    public record CorrelationResult(
            UUID otherUuid,
            String otherName,
            int score,
            ConfidenceTier tier,
            boolean hardLinked,
            boolean coOnlineSeparated,
            boolean sameIp,
            boolean sameSubnet,
            boolean sameNonDefaultSens,
            boolean otherBanned,
            List<EvidenceItem> pros,
            List<EvidenceItem> contras
    ) {
    }

    public record ClusterInfo(
            Set<UUID> members,
            int maxEdgeScore,
            boolean hasBannedMember,
            boolean hasWatchedMember,
            List<String> bannedNames
    ) {
    }

    public record TimezoneEstimate(
            int utcOffsetHours,
            int confidencePct,
            int totalSlots,
            int sleepStartUtc,
            int sleepEndUtc
    ) {
        public static final TimezoneEstimate UNKNOWN = new TimezoneEstimate(
                IpIntelClassifier.UNKNOWN_UTC_OFFSET, 0, 0, -1, -1
        );

        public boolean isAvailable() {
            return utcOffsetHours != IpIntelClassifier.UNKNOWN_UTC_OFFSET && totalSlots >= 24;
        }

        public boolean isConfident() {
            return isAvailable() && confidencePct >= 50;
        }
    }

    /** Diurnal activity template by local hour 0..23 (sleep 02-08, evening peak 17-23). */
    private static final double[] LOCAL_ACTIVITY_TEMPLATE = {
            0.35, 0.15, 0.03, 0.02, 0.02, 0.02, 0.03, 0.06,
            0.14, 0.28, 0.42, 0.55, 0.60, 0.62, 0.70, 0.78,
            0.88, 0.96, 1.00, 1.00, 1.00, 0.96, 0.88, 0.65
    };

    /** Immutable profile snapshot for fast, thread-safe correlation. */
    public record ProfileView(
            UUID uuid,
            String lastName,
            Set<String> names,
            long firstSeen,
            long lastSeen,
            int joins,
            long accountCreatedAt,
            String lastIp,
            Map<String, IpUsage> ips,
            Set<String> externalIps,
            String brand,
            boolean brandSpoofed,
            int proto,
            String hostnameRaw,
            String hostnameNorm,
            Set<String> sessionModNamespaces,
            Set<String> lifetimeModNamespaces,
            String locale,
            int viewDistance,
            int skinParts,
            String mainHand,
            String particleVisibility,
            String chatVisibility,
            boolean chatColors,
            boolean textFiltering,
            boolean allowsListing,
            int sensModePct,
            double sensRaw,
            double sensConf,
            int sensSamples,
            int sensStableSessions,
            long firstPackDlMs,
            String firstPackCachedTier,
            long lastPackLoadMs,
            boolean voiceInstalled,
            boolean voiceConnected,
            boolean voiceDisabled,
            String loginStartUuid,
            int[] activeHours,
            String linkedTelegram,
            String linkedDiscordId,
            String linkedEmail,
            boolean activeBan,
            String activeBanReason,
            boolean watched,
            long packApplyMs,
            int rttMinMs,
            int rttMedMs,
            int rttJitterMs,
            int rttSamples,
            String handshakeSeq,
            String handshakeSeqHash,
            String loginBotFlags
    ) {
        public ProfileView {
            lastName = lastName == null ? "" : lastName;
            names = names == null ? Set.of() : names;
            lastIp = lastIp == null ? "" : lastIp;
            ips = ips == null ? Map.of() : ips;
            externalIps = externalIps == null ? Set.of() : externalIps;
            brand = brand == null ? "" : brand;
            hostnameRaw = hostnameRaw == null ? "" : hostnameRaw;
            hostnameNorm = hostnameNorm == null ? "" : hostnameNorm;
            sessionModNamespaces = sessionModNamespaces == null ? Set.of() : sessionModNamespaces;
            lifetimeModNamespaces = lifetimeModNamespaces == null ? Set.of() : lifetimeModNamespaces;
            locale = locale == null ? "" : locale;
            mainHand = mainHand == null ? "" : mainHand;
            particleVisibility = particleVisibility == null ? "" : particleVisibility;
            chatVisibility = chatVisibility == null ? "" : chatVisibility;
            firstPackCachedTier = firstPackCachedTier == null ? "" : firstPackCachedTier;
            loginStartUuid = loginStartUuid == null ? "" : loginStartUuid;
            activeHours = activeHours == null ? new int[24] : activeHours;
            linkedTelegram = linkedTelegram == null ? "" : linkedTelegram;
            linkedDiscordId = linkedDiscordId == null ? "" : linkedDiscordId;
            linkedEmail = linkedEmail == null ? "" : linkedEmail;
            activeBanReason = activeBanReason == null ? "" : activeBanReason;
            handshakeSeq = handshakeSeq == null ? "" : handshakeSeq;
            handshakeSeqHash = handshakeSeqHash == null ? "" : handshakeSeqHash;
            loginBotFlags = loginBotFlags == null ? "" : loginBotFlags;
        }

        /** Backward-compatible v1.0.0 45-argument constructor. */
        public ProfileView(
                UUID uuid,
                String lastName,
                Set<String> names,
                long firstSeen,
                long lastSeen,
                int joins,
                long accountCreatedAt,
                String lastIp,
                Map<String, IpUsage> ips,
                Set<String> externalIps,
                String brand,
                boolean brandSpoofed,
                int proto,
                String hostnameRaw,
                String hostnameNorm,
                Set<String> sessionModNamespaces,
                Set<String> lifetimeModNamespaces,
                String locale,
                int viewDistance,
                int skinParts,
                String mainHand,
                String particleVisibility,
                String chatVisibility,
                boolean chatColors,
                boolean textFiltering,
                boolean allowsListing,
                int sensModePct,
                double sensRaw,
                double sensConf,
                int sensSamples,
                int sensStableSessions,
                long firstPackDlMs,
                String firstPackCachedTier,
                long lastPackLoadMs,
                boolean voiceInstalled,
                boolean voiceConnected,
                boolean voiceDisabled,
                String loginStartUuid,
                int[] activeHours,
                String linkedTelegram,
                String linkedDiscordId,
                String linkedEmail,
                boolean activeBan,
                String activeBanReason,
                boolean watched
        ) {
            this(
                    uuid, lastName, names, firstSeen, lastSeen, joins, accountCreatedAt,
                    lastIp, ips, externalIps, brand, brandSpoofed, proto,
                    hostnameRaw, hostnameNorm, sessionModNamespaces, lifetimeModNamespaces,
                    locale, viewDistance, skinParts, mainHand, particleVisibility,
                    chatVisibility, chatColors, textFiltering, allowsListing,
                    sensModePct, sensRaw, sensConf, sensSamples, sensStableSessions,
                    firstPackDlMs, firstPackCachedTier, lastPackLoadMs,
                    voiceInstalled, voiceConnected, voiceDisabled, loginStartUuid,
                    activeHours, linkedTelegram, linkedDiscordId, linkedEmail,
                    activeBan, activeBanReason, watched,
                    -1L, -1, -1, -1, 0, "", "", ""
            );
        }

        public Set<String> allKnownIps() {
            Set<String> all = new LinkedHashSet<>(ips.keySet());
            if (!lastIp.isEmpty()) {
                all.add(lastIp);
            }
            all.addAll(externalIps);
            return all;
        }

        public Set<String> effectiveMods() {
            return !sessionModNamespaces.isEmpty() ? sessionModNamespaces : lifetimeModNamespaces;
        }
    }

    /** Precomputed corpus document frequencies for IDF rarity calculation. */
    public static final class CorpusStats {
        public final int totalProfiles;
        public final Map<String, Integer> ipAccountCounts;
        public final Map<String, Integer> modNamespaceDf;
        public final Map<String, Integer> brandDf;
        public final Map<Integer, Integer> protoDf;
        public final Map<String, Integer> hostRawDf;
        public final Map<String, Integer> localeDf;
        public final Map<Integer, Integer> vdDf;
        public final Map<Integer, Integer> skinDf;
        public final Map<String, Integer> particleDf;
        public final Map<Integer, Integer> sensDf;
        public final Map<String, Integer> handshakeSeqDf;
        public final Map<Integer, Integer> timezoneDf;
        public final int totalTimezoneProfiles;
        public final Map<String, IpIntelClassifier.IpIntelRecord> ipIntel;

        private CorpusStats(
                int totalProfiles,
                Map<String, Integer> ipAccountCounts,
                Map<String, Integer> modNamespaceDf,
                Map<String, Integer> brandDf,
                Map<Integer, Integer> protoDf,
                Map<String, Integer> hostRawDf,
                Map<String, Integer> localeDf,
                Map<Integer, Integer> vdDf,
                Map<Integer, Integer> skinDf,
                Map<String, Integer> particleDf,
                Map<Integer, Integer> sensDf,
                Map<String, Integer> handshakeSeqDf,
                Map<Integer, Integer> timezoneDf,
                int totalTimezoneProfiles,
                Map<String, IpIntelClassifier.IpIntelRecord> ipIntel
        ) {
            this.totalProfiles = Math.max(1, totalProfiles);
            this.ipAccountCounts = ipAccountCounts;
            this.modNamespaceDf = modNamespaceDf;
            this.brandDf = brandDf;
            this.protoDf = protoDf;
            this.hostRawDf = hostRawDf;
            this.localeDf = localeDf;
            this.vdDf = vdDf;
            this.skinDf = skinDf;
            this.particleDf = particleDf;
            this.sensDf = sensDf;
            this.handshakeSeqDf = handshakeSeqDf;
            this.timezoneDf = timezoneDf;
            this.totalTimezoneProfiles = Math.max(0, totalTimezoneProfiles);
            this.ipIntel = ipIntel;
        }

        public static CorpusStats build(
                Collection<ProfileView> profiles,
                Map<String, IpIntelClassifier.IpIntelRecord> ipIntel
        ) {
            Map<String, Integer> ipCnt = new HashMap<>();
            Map<String, Integer> modDf = new HashMap<>();
            Map<String, Integer> brandDf = new HashMap<>();
            Map<Integer, Integer> protoDf = new HashMap<>();
            Map<String, Integer> hostDf = new HashMap<>();
            Map<String, Integer> locDf = new HashMap<>();
            Map<Integer, Integer> vdDf = new HashMap<>();
            Map<Integer, Integer> skinDf = new HashMap<>();
            Map<String, Integer> partDf = new HashMap<>();
            Map<Integer, Integer> sensDf = new HashMap<>();
            Map<String, Integer> hsDf = new HashMap<>();
            Map<Integer, Integer> tzDf = new HashMap<>();

            int n = 0;
            int tzTotal = 0;
            for (ProfileView p : profiles) {
                n++;
                for (String ip : p.allKnownIps()) {
                    ipCnt.merge(ip, 1, Integer::sum);
                }
                for (String mod : p.effectiveMods()) {
                    modDf.merge(mod, 1, Integer::sum);
                }
                if (!p.brand().isEmpty()) {
                    brandDf.merge(p.brand().toLowerCase(Locale.ROOT), 1, Integer::sum);
                }
                if (p.proto() > 0) {
                    protoDf.merge(p.proto(), 1, Integer::sum);
                }
                if (!p.hostnameRaw().isEmpty()) {
                    hostDf.merge(p.hostnameRaw(), 1, Integer::sum);
                }
                if (!p.locale().isEmpty()) {
                    locDf.merge(p.locale().toLowerCase(Locale.ROOT), 1, Integer::sum);
                }
                if (p.viewDistance() > 0) {
                    vdDf.merge(p.viewDistance(), 1, Integer::sum);
                }
                if (p.skinParts() >= 0) {
                    skinDf.merge(p.skinParts(), 1, Integer::sum);
                }
                if (!p.particleVisibility().isEmpty()) {
                    partDf.merge(p.particleVisibility(), 1, Integer::sum);
                }
                if (p.sensModePct() >= 0) {
                    sensDf.merge(p.sensModePct(), 1, Integer::sum);
                }
                if (!p.handshakeSeq().isEmpty()) {
                    hsDf.merge(p.handshakeSeq(), 1, Integer::sum);
                }
                TimezoneEstimate tz = estimateTimezone(p.activeHours());
                if (tz.isConfident()) {
                    tzDf.merge(tz.utcOffsetHours(), 1, Integer::sum);
                    tzTotal++;
                }
            }
            return new CorpusStats(
                    n, ipCnt, modDf, brandDf, protoDf, hostDf, locDf, vdDf, skinDf, partDf, sensDf,
                    hsDf, tzDf, tzTotal,
                    ipIntel != null ? ipIntel : Map.of()
            );
        }

        /** Normalized rarity in [0.05, 1.0]: 1.0 for unique features, ~0.05 for &gt;=80% corpus prevalence. */
        public double rarityFactor(int df) {
            double effectiveN = Math.max(20.0, totalProfiles);
            double freq = (Math.max(1, df) + 0.5) / (effectiveN + 1.0);
            if (freq >= 0.80) {
                return 0.05;
            }
            double idf = Math.log(1.0 / freq) / Math.log(2.0);
            return Math.max(0.05, Math.min(1.0, idf / 3.8));
        }

        /**
         * Returns {@code true} when {@code utcOffsetHours} represents the server's dominant regional
         * timezone (&gt;= 35% of confident timezone profiles once at least 10 profiles have estimates).
         */
        public boolean isDominantTimezone(int utcOffsetHours) {
            if (totalTimezoneProfiles < 10) {
                return false;
            }
            int df = timezoneDf.getOrDefault(utcOffsetHours, 0);
            return ((double) df / totalTimezoneProfiles) >= 0.35;
        }

        /**
         * Adaptive IDF rarity in [0.0, 1.0] for an estimated activity timezone across the server corpus.
         * Returns {@code 0.0} for the server's dominant local timezone regardless of server region.
         */
        public double timezoneRarityFactor(int utcOffsetHours) {
            if (isDominantTimezone(utcOffsetHours)) {
                return 0.0;
            }
            int df = timezoneDf.getOrDefault(utcOffsetHours, 1);
            double effectiveN = Math.max(20.0, totalTimezoneProfiles);
            double freq = (Math.max(1, df) + 0.5) / (effectiveN + 1.0);
            if (freq >= 0.80) {
                return 0.0;
            }
            double idf = Math.log(1.0 / freq) / Math.log(2.0);
            return Math.max(0.0, Math.min(1.0, idf / 3.8));
        }

        public double modIdf(String modNs) {
            int df = modNamespaceDf.getOrDefault(modNs, 1);
            double effectiveN = Math.max(20.0, totalProfiles);
            return Math.log((effectiveN + 1.0) / (df + 0.5)) / Math.log(2.0);
        }
    }

    private AltCorrelationEngine() {
    }

    /**
     * Extracts sanitized client mod namespaces from raw C2S {@code minecraft:register} channels.
     * Enforces bounded profile limits and strips vanilla/loader/server boilerplate namespaces.
     */
    public static Set<String> extractCleanModNamespaces(Collection<String> rawChannels) {
        if (rawChannels == null || rawChannels.isEmpty()) {
            return Set.of();
        }
        Set<String> out = new TreeSet<>();
        int seen = 0;
        for (String raw : rawChannels) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            if (++seen > MAX_CHANNELS_PER_PROFILE) {
                break;
            }
            String ch = raw.trim();
            if (ch.length() > MAX_CHANNEL_NAME_LEN) {
                ch = ch.substring(0, MAX_CHANNEL_NAME_LEN);
            }
            String low = ch.toLowerCase(Locale.ROOT);
            int colon = low.indexOf(':');
            String ns = colon > 0 ? low.substring(0, colon) : low;
            if (ns.isEmpty() || BOILERPLATE_NAMESPACES.contains(ns)) {
                continue;
            }
            out.add(ns);
        }
        return out.isEmpty() ? Set.of() : Collections.unmodifiableSet(out);
    }

    /**
     * True C2S brand-spoof detection: inspects ONLY client-sent C2S channels from
     * {@code minecraft:register} (never server-populated {@code player.getListeningPluginChannels()}).
     */
    public static boolean isTrueC2sBrandSpoof(String brand, Collection<String> trueC2sChannels) {
        if (brand == null || !"vanilla".equalsIgnoreCase(brand.trim())) {
            return false;
        }
        if (trueC2sChannels == null || trueC2sChannels.isEmpty()) {
            return false;
        }
        int seen = 0;
        for (String raw : trueC2sChannels) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            if (++seen > MAX_CHANNELS_PER_PROFILE) {
                break;
            }
            String low = raw.trim().toLowerCase(Locale.ROOT);
            if (low.startsWith("minecraft:")
                    || low.equals("bungeecord:main")
                    || low.equals("velocity:player_info")) {
                continue;
            }
            return true;
        }
        return false;
    }

    public static String normalizeHostnameStripDot(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String s = raw.trim();
        int nul = s.indexOf('\0');
        if (nul >= 0) {
            s = s.substring(0, nul);
        }
        int colon = s.lastIndexOf(':');
        if (colon > 0 && !s.contains("]")) {
            s = s.substring(0, colon);
        }
        s = s.trim().toLowerCase(Locale.ROOT);
        while (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    public static CorrelationResult compare(
            ProfileView a,
            ProfileView b,
            CorpusStats corpus,
            PairTemporalStats temporal,
            StaffRelation staffRelation
    ) {
        if (a == null || b == null || a.uuid().equals(b.uuid())) {
            return new CorrelationResult(
                    b != null ? b.uuid() : new UUID(0L, 0L),
                    b != null ? b.lastName() : "",
                    0, ConfidenceTier.UNRELATED, false, false, false, false, false, false,
                    List.of(), List.of()
            );
        }
        PairTemporalStats temp = temporal != null ? temporal : PairTemporalStats.EMPTY;
        StaffRelation rel = staffRelation != null ? staffRelation : StaffRelation.NONE;

        List<EvidenceItem> pros = new ArrayList<>();
        List<EvidenceItem> contras = new ArrayList<>();

        // 0. Staff manual override
        if (rel == StaffRelation.SAME_PERSON) {
            pros.add(new EvidenceItem("STAFF_SAME_PERSON", "Staff", "Confirmed by staff as the same person", 100));
            return new CorrelationResult(
                    b.uuid(), b.lastName(), 100, ConfidenceTier.CONFIRMED,
                    true, false, false, false, false, b.activeBan(),
                    List.copyOf(pros), List.of()
            );
        }
        if (rel == StaffRelation.DIFFERENT_PEOPLE) {
            contras.add(new EvidenceItem("STAFF_DIFFERENT_PEOPLE", "Staff", "Marked by staff as different people", -100));
            return new CorrelationResult(
                    b.uuid(), b.lastName(), 0, ConfidenceTier.CO_ONLINE_SEPARATED,
                    false, true, false, false, false, b.activeBan(),
                    List.of(), List.copyOf(contras)
            );
        }

        int score = 0;
        boolean hardLinked = false;

        // 1. Deterministic hard links (linked Telegram/Discord/Email, non-offline LoginStart UUID)
        if (!a.linkedTelegram().isEmpty() && a.linkedTelegram().equalsIgnoreCase(b.linkedTelegram())) {
            hardLinked = true;
            score += 95;
            pros.add(new EvidenceItem("HARD_TELEGRAM", "2FA Telegram", "Shared Telegram account (@" + a.linkedTelegram() + ")", 95));
        }
        if (!a.linkedDiscordId().isEmpty() && a.linkedDiscordId().equals(b.linkedDiscordId())) {
            hardLinked = true;
            score += 95;
            pros.add(new EvidenceItem("HARD_DISCORD", "Auth Discord", "Shared Discord ID", 95));
        }
        if (!a.linkedEmail().isEmpty() && a.linkedEmail().equalsIgnoreCase(b.linkedEmail())) {
            hardLinked = true;
            score += 95;
            pros.add(new EvidenceItem("HARD_EMAIL", "Auth Email", "Shared email address", 95));
        }
        if (!a.loginStartUuid().isEmpty() && a.loginStartUuid().equalsIgnoreCase(b.loginStartUuid())) {
            hardLinked = true;
            score += 92;
            pros.add(new EvidenceItem("HARD_LOGIN_UUID", "Client UUID", "Shared client LoginStart UUID", 92));
        }

        // 2. Network signals (mutually exclusive best tier + CGNAT/VPN discount & decay)
        Set<String> ipsA = a.allKnownIps();
        Set<String> ipsB = b.allKnownIps();
        List<String> sharedIps = new ArrayList<>();
        for (String ip : ipsA) {
            if (ipsB.contains(ip)) {
                sharedIps.add(ip);
            }
        }
        boolean sameIp = !sharedIps.isEmpty();
        boolean sameSubnet = false;
        int netScore = 0;
        boolean geoContradiction = false;

        if (sameIp) {
            int bestIpPts = 0;
            String bestIpDesc = "";
            for (String ip : sharedIps) {
                IpIntelClassifier.IpIntelRecord intel = corpus.ipIntel.get(ip);
                IpIntelClassifier.NetClass nc = intel != null ? intel.netClass() : IpIntelClassifier.NetClass.UNKNOWN;
                int base = switch (nc) {
                    case RESIDENTIAL_DEDICATED -> 42;
                    case RESIDENTIAL_DYNAMIC -> 30;
                    case MOBILE_CGNAT -> 12;
                    case RESIDENTIAL_PROXY -> 10;
                    case VPN_HOSTING -> 10;
                    case UNKNOWN -> 26;
                };
                int accountsOnIp = corpus.ipAccountCounts.getOrDefault(ip, 2);
                if (accountsOnIp >= 4) {
                    double atten = 1.0 / (Math.log(accountsOnIp) / Math.log(2.0));
                    base = Math.max(4, (int) Math.round(base * atten));
                }
                IpUsage ua = a.ips().get(ip);
                IpUsage ub = b.ips().get(ip);
                boolean within24h = false;
                if (ua != null && ub != null) {
                    long gap = intervalsGapMs(ua.firstSeen(), ua.lastSeen(), ub.firstSeen(), ub.lastSeen());
                    within24h = gap <= 24L * 3_600_000L;
                }
                int totalIp = base + (within24h && !nc.isSharedPool() ? 6 : 0);
                if (totalIp > bestIpPts) {
                    bestIpPts = totalIp;
                    String clsLabel = nc.displayEn();
                    String cntNote = accountsOnIp >= 4 ? (", " + accountsOnIp + " accounts on IP") : "";
                    String timeNote = (within24h && !nc.isSharedPool()) ? ", <24h" : "";
                    bestIpDesc = "Shared IP (" + clsLabel + cntNote + timeNote + ")";
                }
            }
            netScore = bestIpPts;
            score += netScore;
            pros.add(new EvidenceItem("SAME_IP", "Network (IP)", bestIpDesc, netScore));
        } else {
            int bestSubPts = 0;
            String bestSubCode = "";
            String bestSubDesc = "";
            for (String ipA : ipsA) {
                String s64A = IpIntelClassifier.subnet64(ipA);
                String s24A = IpIntelClassifier.subnet24(ipA);
                String s20A = IpIntelClassifier.subnet20(ipA);
                IpIntelClassifier.IpIntelRecord intelA = corpus.ipIntel.get(ipA);
                IpIntelClassifier.NetClass ncA = intelA != null ? intelA.netClass() : IpIntelClassifier.NetClass.UNKNOWN;
                for (String ipB : ipsB) {
                    IpIntelClassifier.IpIntelRecord intelB = corpus.ipIntel.get(ipB);
                    IpIntelClassifier.NetClass ncB = intelB != null ? intelB.netClass() : IpIntelClassifier.NetClass.UNKNOWN;
                    boolean eitherSharedPool = ncA.isSharedPool() || ncB.isSharedPool();

                    if (!s64A.isEmpty() && s64A.equals(IpIntelClassifier.subnet64(ipB))) {
                        sameSubnet = true;
                        int pts = eitherSharedPool ? 4 : 28;
                        if (pts > bestSubPts) {
                            bestSubPts = pts;
                            bestSubCode = "SUBNET_IPV6_64";
                            bestSubDesc = "Shared IPv6 /64 subnet (" + ncA.displayEn() + ")";
                        }
                    } else if (!s24A.isEmpty() && s24A.equals(IpIntelClassifier.subnet24(ipB))) {
                        sameSubnet = true;
                        IpUsage ua = a.ips().get(ipA);
                        IpUsage ub = b.ips().get(ipB);
                        boolean within48h = ua != null && ub != null
                                && intervalsGapMs(ua.firstSeen(), ua.lastSeen(), ub.firstSeen(), ub.lastSeen()) <= 48L * 3_600_000L;
                        int pts = eitherSharedPool ? 2 : (within48h ? 14 : 9);
                        if (pts > bestSubPts) {
                            bestSubPts = pts;
                            bestSubCode = "SUBNET_IPV4_24";
                            bestSubDesc = "Shared /24 subnet ("
                                    + (eitherSharedPool ? "CGNAT/VPN pool" : (within48h ? "residential ISP, <48h" : "residential ISP"))
                                    + ")";
                        }
                    } else if (!eitherSharedPool && !s20A.isEmpty() && s20A.equals(IpIntelClassifier.subnet20(ipB))
                            && intelA != null && intelB != null
                            && !intelA.asn().isEmpty() && intelA.asn().equalsIgnoreCase(intelB.asn())) {
                        int pts = 8;
                        if (pts > bestSubPts) {
                            bestSubPts = pts;
                            bestSubCode = "SUBNET_IPV4_20";
                            bestSubDesc = "Adjacent /20 pool on same ISP (" + intelA.asn() + ")";
                        }
                    }
                }
            }
            if (bestSubPts > 0) {
                netScore = bestSubPts;
                score += netScore;
                pros.add(new EvidenceItem(bestSubCode, "Subnet", bestSubDesc, netScore));
            } else {
                GeoEvaluation geo = evaluateGeoRelation(a, b, corpus);
                if (geo.points > 0) {
                    netScore = geo.points;
                    score += geo.points;
                    pros.add(new EvidenceItem(geo.code, "Geo/ISP", geo.detail, geo.points));
                } else if (geo.points < 0) {
                    geoContradiction = true;
                    score += geo.points;
                    contras.add(new EvidenceItem(geo.code, "Geo Contradiction", geo.detail, geo.points));
                }
            }
        }

        // 3. Client brand, mods, protocol, handshake hostname, and client settings (IDF-weighted)
        int clientScore = 0;

        // 3a. Custom mod namespaces (IDF-weighted Jaccard)
        Set<String> modsA = a.effectiveMods();
        Set<String> modsB = b.effectiveMods();
        if (!modsA.isEmpty() && !modsB.isEmpty()) {
            double interW = 0.0;
            double unionW = 0.0;
            int interCount = 0;
            Set<String> union = new HashSet<>(modsA);
            union.addAll(modsB);
            for (String m : union) {
                double w = corpus.modIdf(m);
                unionW += w;
                if (modsA.contains(m) && modsB.contains(m)) {
                    interW += w;
                    interCount++;
                }
            }
            if (interCount > 0 && unionW > 0.0) {
                double jaccard = interW / unionW;
                int modPts;
                if (interCount >= 2) {
                    modPts = (int) Math.round(32.0 * jaccard * Math.min(1.0, (interCount + 1.0) / 4.0));
                } else {
                    String onlyMod = modsA.stream().filter(modsB::contains).findFirst().orElse("");
                    int df = corpus.modNamespaceDf.getOrDefault(onlyMod, 1);
                    modPts = (df <= 2 && jaccard >= 0.85) ? 20 : (int) Math.round(12.0 * jaccard);
                }
                if (modPts > 0) {
                    clientScore += modPts;
                    pros.add(new EvidenceItem("MODS_MATCH", "Modpack",
                            "Matched " + interCount + "/" + union.size() + " custom mods (IDF " + Math.round(jaccard * 100) + "%)",
                            modPts));
                }
            } else if (modsA.size() >= 3 && modsB.size() >= 3) {
                score -= 8;
                contras.add(new EvidenceItem("MODS_DIVERGENT", "Different Mods",
                        "0 shared mods across modpacks of size " + modsA.size() + " and " + modsB.size(), -8));
            }
        }

        // 3b. Client brand
        if (!a.brand().isEmpty() && !b.brand().isEmpty()) {
            String ba = a.brand().toLowerCase(Locale.ROOT);
            String bb = b.brand().toLowerCase(Locale.ROOT);
            if (ba.equals(bb)) {
                int pts;
                if ("fabric".equals(ba) || "vanilla".equals(ba)) {
                    pts = 2;
                } else {
                    int df = corpus.brandDf.getOrDefault(ba, 1);
                    pts = Math.max(3, (int) Math.round(10.0 * corpus.rarityFactor(df)));
                }
                clientScore += pts;
                pros.add(new EvidenceItem("BRAND_MATCH", "Client Brand", "Same client (" + a.brand() + ")", pts));
            } else {
                score -= 4;
                contras.add(new EvidenceItem("BRAND_DIFF", "Different Client", a.brand() + " vs " + b.brand(), -4));
            }
        }

        // 3c. Exact protocol version
        if (a.proto() > 0 && b.proto() > 0) {
            if (a.proto() == b.proto()) {
                int df = corpus.protoDf.getOrDefault(a.proto(), 1);
                int pts = Math.max(2, (int) Math.round(8.0 * corpus.rarityFactor(df)));
                clientScore += pts;
                pros.add(new EvidenceItem("PROTO_MATCH", "Protocol", "Version " + a.proto(), pts));
            } else {
                score -= 4;
                contras.add(new EvidenceItem("PROTO_DIFF", "Different Version", "Protocol " + a.proto() + " vs " + b.proto(), -4));
            }
        }

        // 3d. Raw handshake address/port
        if (!a.hostnameRaw().isEmpty() && !b.hostnameRaw().isEmpty()) {
            if (a.hostnameRaw().equals(b.hostnameRaw())) {
                int df = corpus.hostRawDf.getOrDefault(a.hostnameRaw(), 1);
                int pts = Math.max(2, (int) Math.round(12.0 * corpus.rarityFactor(df)));
                clientScore += pts;
                pros.add(new EvidenceItem("HOSTNAME_EXACT", "Server Address", "Exact match " + a.hostnameRaw(), pts));
            } else if (!a.hostnameNorm().isEmpty() && a.hostnameNorm().equals(b.hostnameNorm())) {
                clientScore += 1;
            }
        }

        // 3e. Client settings — score ONLY non-default matches (capped at +18 / -8)
        int settingsPts = 0;
        int settingsContras = 0;
        List<String> matchedNonDefaults = new ArrayList<>();

        if (a.skinParts() >= 0 && b.skinParts() >= 0) {
            if (a.skinParts() == b.skinParts() && a.skinParts() != 0x7F) {
                int df = corpus.skinDf.getOrDefault(a.skinParts(), 1);
                int p = Math.max(3, (int) Math.round(7.0 * corpus.rarityFactor(df)));
                settingsPts += p;
                matchedNonDefaults.add("skin 0x" + Integer.toHexString(a.skinParts()));
            } else if (a.skinParts() != b.skinParts() && a.skinParts() != 0x7F && b.skinParts() != 0x7F) {
                settingsContras += 2;
            }
        }
        if (a.viewDistance() > 0 && b.viewDistance() > 0) {
            if (a.viewDistance() == b.viewDistance() && a.viewDistance() != 12) {
                int df = corpus.vdDf.getOrDefault(a.viewDistance(), 1);
                int p = Math.max(2, (int) Math.round(5.0 * corpus.rarityFactor(df)));
                settingsPts += p;
                matchedNonDefaults.add("view distance " + a.viewDistance());
            } else if (Math.abs(a.viewDistance() - b.viewDistance()) >= 12) {
                settingsContras += 2;
            }
        }
        if (!a.locale().isEmpty() && !b.locale().isEmpty()) {
            String la = a.locale().toLowerCase(Locale.ROOT);
            String lb = b.locale().toLowerCase(Locale.ROOT);
            if (la.equals(lb)) {
                int df = corpus.localeDf.getOrDefault(la, 1);
                boolean isDefaultOrDominant = "en_us".equals(la)
                        || (corpus.totalProfiles >= 20 && ((double) df / corpus.totalProfiles) >= 0.35);
                if (!isDefaultOrDominant) {
                    int p = Math.max(3, (int) Math.round(6.0 * corpus.rarityFactor(df)));
                    settingsPts += p;
                    matchedNonDefaults.add("locale " + a.locale());
                }
            } else {
                settingsContras += 2;
            }
        }
        if ("LEFT".equalsIgnoreCase(a.mainHand()) && "LEFT".equalsIgnoreCase(b.mainHand())) {
            settingsPts += 8;
            matchedNonDefaults.add("left main hand");
        } else if (!a.mainHand().isEmpty() && !b.mainHand().isEmpty() && !a.mainHand().equalsIgnoreCase(b.mainHand())) {
            settingsContras += 3;
        }
        if (!a.particleVisibility().isEmpty() && a.particleVisibility().equals(b.particleVisibility())
                && !"ALL".equalsIgnoreCase(a.particleVisibility())) {
            int df = corpus.particleDf.getOrDefault(a.particleVisibility(), 1);
            int p = Math.max(2, (int) Math.round(4.0 * corpus.rarityFactor(df)));
            settingsPts += p;
            matchedNonDefaults.add("particles " + a.particleVisibility());
        }
        if (a.textFiltering() && b.textFiltering()) {
            settingsPts += 5;
            matchedNonDefaults.add("text filtering");
        }
        if (!a.chatColors() && !b.chatColors()) {
            settingsPts += 5;
            matchedNonDefaults.add("chat colors off");
        }
        if (!a.allowsListing() && !b.allowsListing()) {
            settingsPts += 5;
            matchedNonDefaults.add("hidden from server list");
        }
        if (!a.chatVisibility().isEmpty() && a.chatVisibility().equals(b.chatVisibility())
                && !"FULL".equalsIgnoreCase(a.chatVisibility())) {
            settingsPts += 4;
            matchedNonDefaults.add("chat " + a.chatVisibility());
        }

        int cappedSettings = Math.min(18, settingsPts);
        if (cappedSettings > 0) {
            clientScore += cappedSettings;
            pros.add(new EvidenceItem("SETTINGS_RARE_MATCH", "Client Settings",
                    "Rare settings: " + String.join(", ", matchedNonDefaults), cappedSettings));
        }
        int cappedSettingsContra = Math.min(8, settingsContras);
        if (cappedSettingsContra > 0) {
            score -= cappedSettingsContra;
            contras.add(new EvidenceItem("SETTINGS_DIVERGENT", "Client Settings",
                    "Divergent client settings", -cappedSettingsContra));
        }

        // 3f. Simple Voice Chat state
        if (a.voiceInstalled() && b.voiceInstalled() && a.voiceDisabled() == b.voiceDisabled()) {
            if (a.voiceDisabled()) {
                clientScore += 4;
                pros.add(new EvidenceItem("VOICE_DISABLED_MATCH", "Voice Chat",
                        "Both have VoiceChat installed and disabled", 4));
            }
        } else if (a.voiceInstalled() != b.voiceInstalled() && a.joins() >= 2 && b.joins() >= 2) {
            score -= 3;
            contras.add(new EvidenceItem("VOICE_INSTALL_DIFF", "Voice Chat",
                    "One has VoiceChat installed and the other does not", -3));
        }

        // 3g. Login packet sequence signature (CONFIGURATION phase order, IDF-weighted)
        if (!a.handshakeSeq().isEmpty() && !b.handshakeSeq().isEmpty()) {
            if (a.handshakeSeq().equals(b.handshakeSeq())) {
                int df = corpus.handshakeSeqDf.getOrDefault(a.handshakeSeq(), 1);
                int pts = (int) Math.round(8.0 * corpus.rarityFactor(df));
                if (pts >= 3) {
                    clientScore += pts;
                    String label = !a.handshakeSeqHash().isEmpty() ? a.handshakeSeqHash() : a.handshakeSeq();
                    pros.add(new EvidenceItem("HANDSHAKE_SEQ_MATCH", "Handshake",
                            "Rare login packet sequence (" + label + ")", pts));
                }
            } else if (a.proto() > 0 && a.proto() == b.proto()) {
                score -= 3;
                contras.add(new EvidenceItem("HANDSHAKE_SEQ_DIFF", "Handshake",
                        "Different login packet order on same protocol", -3));
            }
        }

        score += clientScore;

        // 4. Mouse sensitivity biometrics (only when confident and sufficiently sampled)
        boolean sameNonDefaultSens = false;
        boolean sensReadyA = a.sensModePct() >= 0 && a.sensConf() >= MouseSensitivityAnalyzer.MIN_CONFIDENCE
                && a.sensSamples() >= MouseSensitivityAnalyzer.MIN_ESTIMATE_SAMPLES;
        boolean sensReadyB = b.sensModePct() >= 0 && b.sensConf() >= MouseSensitivityAnalyzer.MIN_CONFIDENCE
                && b.sensSamples() >= MouseSensitivityAnalyzer.MIN_ESTIMATE_SAMPLES;
        if (sensReadyA && sensReadyB) {
            double diff = (a.sensRaw() >= 0 && b.sensRaw() >= 0)
                    ? Math.abs(a.sensRaw() - b.sensRaw())
                    : Math.abs(a.sensModePct() - b.sensModePct());
            if (diff <= 1.0) {
                int pct = a.sensModePct();
                int sensPts;
                if (MouseSensitivityAnalyzer.isDefaultSensitivity(pct)) {
                    sensPts = 1;
                } else if (MouseSensitivityAnalyzer.isCommonRoundSensitivity(pct)) {
                    int df = corpus.sensDf.getOrDefault(pct, 1);
                    sensPts = Math.max(6, (int) Math.round(12.0 * corpus.rarityFactor(df)));
                    sameNonDefaultSens = true;
                } else {
                    int df = corpus.sensDf.getOrDefault(pct, 1);
                    sensPts = Math.max(15, (int) Math.round(22.0 * corpus.rarityFactor(df)));
                    sameNonDefaultSens = true;
                }
                score += sensPts;
                if (sensPts >= 4) {
                    pros.add(new EvidenceItem("MOUSE_SENS_MATCH", "Mouse Biometrics",
                            "Rare sensitivity " + pct + "%", sensPts));
                }
            } else if (diff >= 10.0 && a.sensStableSessions() >= 2 && b.sensStableSessions() >= 2) {
                score -= 10;
                contras.add(new EvidenceItem("MOUSE_SENS_DIFF", "Mouse Biometrics",
                        "Stably divergent sensitivity (" + a.sensModePct() + "% vs " + b.sensModePct() + "%)", -10));
            }
        }

        // 5. Temporal signals: rapid account handoff, batch registration, active hours cosine
        int tempScore = 0;
        boolean hasTechnicalCorroboration = sameIp || sameSubnet || clientScore >= 18 || sameNonDefaultSens;
        if (temp.handoffCount() > 0 && hasTechnicalCorroboration) {
            int hPts;
            if (temp.handoffCount() >= 2) {
                hPts = 24;
            } else if (temp.minHandoffGapMs() <= 60_000L) {
                hPts = 18;
            } else {
                hPts = 14;
            }
            tempScore += hPts;
            long sec = Math.max(1L, temp.minHandoffGapMs() / 1000L);
            pros.add(new EvidenceItem("HANDOFF", "Account Handoff",
                    "Account switch in " + sec + "s (occurrences: " + temp.handoffCount() + ")", hPts));
        }

        if (a.accountCreatedAt() > 0L && b.accountCreatedAt() > 0L
                && Math.abs(a.accountCreatedAt() - b.accountCreatedAt()) <= 30L * 60_000L
                && (sameIp || sameSubnet || clientScore >= 15)) {
            tempScore += 8;
            pros.add(new EvidenceItem("BATCH_REGISTRATION", "Registration",
                    "Registered within 30 minutes of each other", 8));
        }

        double hoursCos = activeHoursCosine(a.activeHours(), b.activeHours());
        boolean penalizedHours = false;
        if (hoursCos >= 0.0) {
            if (hoursCos < 0.15) {
                score -= 6;
                penalizedHours = true;
                contras.add(new EvidenceItem("ACTIVE_HOURS_DIFF", "Timezone", "Divergent active play hours", -6));
            } else if (hoursCos >= 0.80 && hasTechnicalCorroboration) {
                tempScore += 3;
                pros.add(new EvidenceItem("ACTIVE_HOURS_MATCH", "Activity", "Matching active play hours", 3));
            }
        }

        // Diurnal timezone correlation with adaptive corpus IDF rarity (geography-agnostic)
        TimezoneEstimate tzA = estimateTimezone(a.activeHours());
        TimezoneEstimate tzB = estimateTimezone(b.activeHours());
        if (tzA.isConfident() && tzB.isConfident()) {
            int tzDiff = circularHourDiff(tzA.utcOffsetHours(), tzB.utcOffsetHours());
            if (tzDiff >= 5 && !penalizedHours) {
                score -= 5;
                contras.add(new EvidenceItem("TIMEZONE_DIFF", "Timezone",
                        "Different activity timezones (~" + IpIntelClassifier.formatUtcOffset(tzA.utcOffsetHours())
                                + " vs ~" + IpIntelClassifier.formatUtcOffset(tzB.utcOffsetHours()) + ")", -5));
            } else if (tzDiff <= 1 && hasTechnicalCorroboration) {
                double rarity = Math.min(
                        corpus.timezoneRarityFactor(tzA.utcOffsetHours()),
                        corpus.timezoneRarityFactor(tzB.utcOffsetHours())
                );
                int tzPts = (int) Math.round(6.0 * rarity);
                if (tzPts >= 2) {
                    tempScore += tzPts;
                    pros.add(new EvidenceItem("TIMEZONE_RARE_MATCH", "Timezone",
                            "Shared rare activity timezone (~" + IpIntelClassifier.formatUtcOffset(tzA.utcOffsetHours()) + ")",
                            tzPts));
                }
            }
        }

        // Baseline latency (RTT) profile similarity / divergence
        if (a.rttSamples() >= 5 && b.rttSamples() >= 5 && a.rttMinMs() > 0 && b.rttMinMs() > 0) {
            int rttDiff = Math.abs(a.rttMinMs() - b.rttMinMs());
            if (rttDiff <= 5 && a.rttMinMs() >= 15 && hasTechnicalCorroboration) {
                tempScore += 3;
                pros.add(new EvidenceItem("RTT_SIMILAR", "Latency (RTT)",
                        "Similar baseline RTT (min " + a.rttMinMs() + " / " + b.rttMinMs() + " ms)", 3));
            } else if (rttDiff >= 65 && !hasAnySharedOrVpnIp(a, corpus) && !hasAnySharedOrVpnIp(b, corpus)) {
                score -= 4;
                contras.add(new EvidenceItem("RTT_DIVERGENT", "Latency (RTT)",
                        "Strongly divergent baseline RTT (" + a.rttMinMs() + " vs " + b.rttMinMs() + " ms)", -4));
            }
        }

        // Resource pack local unpack speed (CPU / disk hardware fingerprint)
        if (a.packApplyMs() >= 80L && a.packApplyMs() <= 20_000L
                && b.packApplyMs() >= 80L && b.packApplyMs() <= 20_000L) {
            double hi = Math.max(a.packApplyMs(), b.packApplyMs());
            double lo = Math.min(a.packApplyMs(), b.packApplyMs());
            double ratio = hi / lo;
            if (ratio <= 1.18 && hasTechnicalCorroboration) {
                tempScore += 3;
                pros.add(new EvidenceItem("PACK_APPLY_SIMILAR", "PC (Pack Apply)",
                        "Similar resource-pack apply speed (" + a.packApplyMs() + " / " + b.packApplyMs() + " ms)", 3));
            } else if (ratio >= 4.5 && a.joins() >= 2 && b.joins() >= 2) {
                score -= 3;
                contras.add(new EvidenceItem("PACK_APPLY_DIFF", "PC (Pack Apply)",
                        "Strongly different unpack speed (" + a.packApplyMs() + " vs " + b.packApplyMs() + " ms)", -3));
            }
        }
        score += tempScore;

        // 6. Resource pack cache on first join (prior booster, ONLY without geo contradiction and with corroboration)
        boolean cacheEligible = !geoContradiction && (sameIp || sameSubnet || temp.handoffCount() > 0
                || clientScore >= 32 || (clientScore >= 22 && sameNonDefaultSens));
        if (cacheEligible) {
            String tier = pickFreshCacheTier(a, b);
            if ("STRONG".equals(tier)) {
                score += 15;
                long dl = "STRONG".equals(a.firstPackCachedTier()) ? a.firstPackDlMs() : b.firstPackDlMs();
                pros.add(new EvidenceItem("PACK_CACHE_STRONG", "Resource Pack Cache",
                        "Instant local cache hit on first join (" + dl + " ms)", 15));
            } else if ("LIKELY".equals(tier)) {
                score += 8;
                long dl = "LIKELY".equals(a.firstPackCachedTier()) ? a.firstPackDlMs() : b.firstPackDlMs();
                pros.add(new EvidenceItem("PACK_CACHE_LIKELY", "Resource Pack Cache",
                        "Likely local cache hit on first join (" + dl + " ms)", 8));
            }
        }

        // 7. Nickname similarity (auxiliary booster, requires technical corroboration)
        if ((netScore + clientScore + tempScore) >= 15 && isSimilarNickname(a.lastName(), b.lastName())) {
            score += 8;
            pros.add(new EvidenceItem("NICKNAME_SIMILAR", "Username",
                    "Similar username (" + a.lastName() + " / " + b.lastName() + ")", 8));
        }

        // 8. Critical anti-FP counter-signal: CO-ONLINE (simultaneous active play)
        boolean coOnlineSeparated = false;
        if (temp.activeCoOnlineSec() >= 60L || temp.coOnlineEpisodes() >= 3) {
            score -= 45;
            long mins = Math.max(1L, temp.activeCoOnlineSec() / 60L);
            contras.add(new EvidenceItem("CO_ONLINE_STRONG", "Co-Online",
                    "Simultaneous active play (" + mins + " min, episodes: " + temp.coOnlineEpisodes() + ")", -45));
            if (!hardLinked) {
                coOnlineSeparated = true;
            }
        } else if (temp.activeCoOnlineSec() >= 20L) {
            score -= 20;
            contras.add(new EvidenceItem("CO_ONLINE_MINOR", "Co-Online",
                    "Simultaneous activity (" + temp.activeCoOnlineSec() + "s)", -20));
        }

        int finalScore = Math.max(0, Math.min(100, score));
        if (coOnlineSeparated && finalScore > 45) {
            finalScore = 45;
        }
        ConfidenceTier tier;
        if (coOnlineSeparated) {
            tier = ConfidenceTier.CO_ONLINE_SEPARATED;
        } else if (finalScore >= 90 || hardLinked) {
            tier = ConfidenceTier.CONFIRMED;
        } else if (finalScore >= 75) {
            tier = ConfidenceTier.HIGH;
        } else if (finalScore >= 55) {
            tier = ConfidenceTier.MEDIUM;
        } else if (finalScore >= 35) {
            tier = ConfidenceTier.WEAK;
        } else {
            tier = ConfidenceTier.UNRELATED;
        }

        return new CorrelationResult(
                b.uuid(), b.lastName(), finalScore, tier,
                hardLinked, coOnlineSeparated, sameIp, sameSubnet, sameNonDefaultSens,
                b.activeBan(),
                List.copyOf(pros), List.copyOf(contras)
        );
    }

    /**
     * Finds the connected component (alt cluster) for the target player over edges &gt;= 75% (or hard links).
     */
    public static ClusterInfo findCluster(
            UUID startUuid,
            Map<UUID, ProfileView> allProfiles,
            CorpusStats corpus,
            TemporalLookup temporalLookup,
            StaffRelationLookup relationLookup
    ) {
        if (startUuid == null || allProfiles == null || !allProfiles.containsKey(startUuid)) {
            return new ClusterInfo(Set.of(), 0, false, false, List.of());
        }
        Set<UUID> visited = new LinkedHashSet<>();
        Deque<UUID> queue = new ArrayDeque<>();
        visited.add(startUuid);
        queue.add(startUuid);

        int maxEdge = 0;
        while (!queue.isEmpty() && visited.size() < MAX_CLUSTER_SIZE) {
            UUID curId = queue.poll();
            ProfileView cur = allProfiles.get(curId);
            if (cur == null) {
                continue;
            }
            for (ProfileView other : allProfiles.values()) {
                if (visited.contains(other.uuid())) {
                    continue;
                }
                PairTemporalStats temp = temporalLookup != null ? temporalLookup.get(curId, other.uuid()) : PairTemporalStats.EMPTY;
                StaffRelation rel = relationLookup != null ? relationLookup.get(curId, other.uuid()) : StaffRelation.NONE;
                CorrelationResult res = compare(cur, other, corpus, temp, rel);
                if (!res.coOnlineSeparated() && (res.hardLinked() || res.score() >= CLUSTER_EDGE_THRESHOLD)) {
                    maxEdge = Math.max(maxEdge, res.score());
                    visited.add(other.uuid());
                    queue.add(other.uuid());
                    if (visited.size() >= MAX_CLUSTER_SIZE) {
                        break;
                    }
                }
            }
        }

        boolean hasBanned = false;
        boolean hasWatched = false;
        List<String> bannedNames = new ArrayList<>();
        for (UUID uid : visited) {
            ProfileView p = allProfiles.get(uid);
            if (p == null) {
                continue;
            }
            if (p.activeBan()) {
                hasBanned = true;
                bannedNames.add(p.lastName());
            }
            if (p.watched()) {
                hasWatched = true;
            }
        }
        return new ClusterInfo(Collections.unmodifiableSet(visited), maxEdge, hasBanned, hasWatched, List.copyOf(bannedNames));
    }

    @FunctionalInterface
    public interface TemporalLookup {
        PairTemporalStats get(UUID a, UUID b);
    }

    @FunctionalInterface
    public interface StaffRelationLookup {
        StaffRelation get(UUID a, UUID b);
    }

    private record GeoEvaluation(String code, int points, String detail) {
    }

    private static GeoEvaluation evaluateGeoRelation(ProfileView a, ProfileView b, CorpusStats corpus) {
        IpIntelClassifier.IpIntelRecord ia = corpus.ipIntel.get(a.lastIp());
        IpIntelClassifier.IpIntelRecord ib = corpus.ipIntel.get(b.lastIp());
        if (ia == null || ib == null) {
            return new GeoEvaluation("", 0, "");
        }
        // Zero geo penalty if either profile has ever used a VPN, hosting IP, or mobile CGNAT
        if (hasAnySharedOrVpnIp(a, corpus) || hasAnySharedOrVpnIp(b, corpus)) {
            return new GeoEvaluation("", 0, "");
        }
        if (!ia.netClass().isCleanResidential() || !ib.netClass().isCleanResidential()) {
            return new GeoEvaluation("", 0, "");
        }
        if (!ia.country().isEmpty() && !ib.country().isEmpty() && !ia.country().equalsIgnoreCase(ib.country())) {
            return new GeoEvaluation("GEO_DIFF_COUNTRY", -20,
                    "Clean residential ISPs in different countries (" + ia.country() + " vs " + ib.country() + ")");
        }
        String cityA = ia.effectiveCity();
        String cityB = ib.effectiveCity();
        if (!cityA.isEmpty() && !cityB.isEmpty()) {
            if (cityA.equalsIgnoreCase(cityB) || IpIntelClassifier.sameCityLoose(cityA, cityB)) {
                if (!ia.asn().isEmpty() && ia.asn().equalsIgnoreCase(ib.asn())) {
                    return new GeoEvaluation("GEO_SAME_CITY_ISP", 3,
                            "Same city and ISP (" + cityA + ", " + ia.asn() + ")");
                }
                return new GeoEvaluation("", 0, "");
            } else if (!ia.asn().isEmpty() && !ib.asn().isEmpty() && !ia.asn().equalsIgnoreCase(ib.asn())) {
                return new GeoEvaluation("GEO_DIFF_CITY_ISP", -12,
                        "Different cities and residential ISPs (" + cityA + " vs " + cityB + ")");
            }
        }
        return new GeoEvaluation("", 0, "");
    }

    private static boolean hasAnySharedOrVpnIp(ProfileView p, CorpusStats corpus) {
        for (String ip : p.allKnownIps()) {
            IpIntelClassifier.IpIntelRecord r = corpus.ipIntel.get(ip);
            if (r != null && (r.netClass().isSharedPool() || r.isSuspicious() || r.mobile())) {
                return true;
            }
        }
        return false;
    }

    private static String pickFreshCacheTier(ProfileView a, ProfileView b) {
        String ta = a.firstPackCachedTier();
        String tb = b.firstPackCachedTier();
        if ("STRONG".equals(ta) || "STRONG".equals(tb)) {
            return "STRONG";
        }
        if ("LIKELY".equals(ta) || "LIKELY".equals(tb)) {
            return "LIKELY";
        }
        return "";
    }

    private static long intervalsGapMs(long aStart, long aEnd, long bStart, long bEnd) {
        long sA = Math.min(aStart, aEnd);
        long eA = Math.max(aStart, aEnd);
        long sB = Math.min(bStart, bEnd);
        long eB = Math.max(bStart, bEnd);
        if (eA < sB) {
            return sB - eA;
        }
        if (eB < sA) {
            return sA - eB;
        }
        return 0L;
    }

    /** Cosine similarity of 24-hour activity histograms; returns -1.0 if either profile has &lt;10 hours of data. */
    public static double activeHoursCosine(int[] hA, int[] hB) {
        if (hA == null || hB == null || hA.length != 24 || hB.length != 24) {
            return -1.0;
        }
        int sumA = 0;
        int sumB = 0;
        double dot = 0.0;
        double normA = 0.0;
        double normB = 0.0;
        for (int i = 0; i < 24; i++) {
            int va = Math.max(0, hA[i]);
            int vb = Math.max(0, hB[i]);
            sumA += va;
            sumB += vb;
            dot += (double) va * vb;
            normA += (double) va * va;
            normB += (double) vb * vb;
        }
        // 1 slot = 10 minutes of activity -> 60 slots = 10 hours
        if (sumA < 60 || sumB < 60 || normA <= 0.0 || normB <= 0.0) {
            return -1.0;
        }
        return dot / (Math.sqrt(normA) * Math.sqrt(normB));
    }

    public static boolean isSimilarNickname(String rawA, String rawB) {
        if (rawA == null || rawB == null) {
            return false;
        }
        String a = rawA.trim().toLowerCase(Locale.ROOT);
        String b = rawB.trim().toLowerCase(Locale.ROOT);
        if (a.length() < 5 || b.length() < 5 || a.equals(b)) {
            return false;
        }
        int commonPrefix = 0;
        int minLen = Math.min(a.length(), b.length());
        while (commonPrefix < minLen && a.charAt(commonPrefix) == b.charAt(commonPrefix)) {
            commonPrefix++;
        }
        if (commonPrefix >= 6) {
            return true;
        }
        if (Math.abs(a.length() - b.length()) <= 3 && minLen >= 6) {
            return levenshtein(a, b) <= 3;
        }
        return false;
    }

    private static int levenshtein(String a, String b) {
        int[] prev = new int[b.length() + 1];
        int[] curr = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            prev[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            curr[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                curr[j] = Math.min(Math.min(curr[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] tmp = prev;
            prev = curr;
            curr = tmp;
        }
        return prev[b.length()];
    }

    public static List<CorrelationResult> rankMatches(
            ProfileView target,
            Collection<ProfileView> all,
            CorpusStats corpus,
            TemporalLookup temporalLookup,
            StaffRelationLookup relationLookup,
            int limit
    ) {
        List<CorrelationResult> out = new ArrayList<>();
        for (ProfileView other : all) {
            if (other.uuid().equals(target.uuid())) {
                continue;
            }
            PairTemporalStats temp = temporalLookup != null ? temporalLookup.get(target.uuid(), other.uuid()) : PairTemporalStats.EMPTY;
            StaffRelation rel = relationLookup != null ? relationLookup.get(target.uuid(), other.uuid()) : StaffRelation.NONE;
            CorrelationResult res = compare(target, other, corpus, temp, rel);
            if (res.score() > 0 || res.sameIp() || res.sameSubnet() || res.hardLinked() || res.coOnlineSeparated()) {
                out.add(res);
            }
        }
        out.sort(Comparator.comparingInt(CorrelationResult::score).reversed()
                .thenComparing(CorrelationResult::hardLinked, Comparator.reverseOrder())
                .thenComparing(CorrelationResult::sameIp, Comparator.reverseOrder()));
        return out.size() <= limit ? out : out.subList(0, limit);
    }

    /**
     * Estimates a player's probable UTC timezone offset ({@code UTC-11..UTC+12}) by correlating
     * their 24-hour UTC active-play histogram against a standard diurnal activity curve.
     */
    public static TimezoneEstimate estimateTimezone(int[] activeHoursUtc) {
        if (activeHoursUtc == null || activeHoursUtc.length != 24) {
            return TimezoneEstimate.UNKNOWN;
        }
        int totalSlots = 0;
        int activeDistinct = 0;
        double normObs = 0.0;
        for (int h = 0; h < 24; h++) {
            int v = Math.max(0, activeHoursUtc[h]);
            totalSlots += v;
            if (v > 0) {
                activeDistinct++;
            }
            normObs += (double) v * v;
        }
        // Require at least 4 hours of active play (24 ten-minute slots) across >= 5 distinct UTC hours
        if (totalSlots < 24 || activeDistinct < 5 || normObs <= 0.0) {
            return TimezoneEstimate.UNKNOWN;
        }
        double sqrtObs = Math.sqrt(normObs);
        double normTpl = 0.0;
        for (double t : LOCAL_ACTIVITY_TEMPLATE) {
            normTpl += t * t;
        }
        double sqrtTpl = Math.sqrt(normTpl);

        double[] sims = new double[24];
        int bestOffset = 0;
        double bestSim = -1.0;
        for (int idx = 0; idx < 24; idx++) {
            int offset = idx - 11; // [-11 .. +12]
            double dot = 0.0;
            for (int utcH = 0; utcH < 24; utcH++) {
                int localH = Math.floorMod(utcH + offset, 24);
                dot += Math.max(0, activeHoursUtc[utcH]) * LOCAL_ACTIVITY_TEMPLATE[localH];
            }
            double sim = dot / (sqrtObs * sqrtTpl);
            sims[idx] = sim;
            if (sim > bestSim) {
                bestSim = sim;
                bestOffset = offset;
            }
        }
        double[] sorted = sims.clone();
        java.util.Arrays.sort(sorted);
        double medianSim = (sorted[11] + sorted[12]) * 0.5;
        double contrast = Math.max(0.0, bestSim - medianSim);
        double sampleFactor = Math.min(1.0, totalSlots / 72.0); // 12 hours of active play -> 1.0
        double rawConf = (0.45 * Math.min(1.0, bestSim / 0.85) + 0.55 * Math.min(1.0, contrast / 0.30))
                * (0.55 + 0.45 * sampleFactor);
        int confPct = Math.max(10, Math.min(96, (int) Math.round(rawConf * 100.0)));

        // Identify the 7-hour window of minimum activity (probable sleep window) in UTC
        int bestSleepStart = 0;
        int minSleepSum = Integer.MAX_VALUE;
        for (int s = 0; s < 24; s++) {
            int sum = 0;
            for (int k = 0; k < 7; k++) {
                sum += Math.max(0, activeHoursUtc[(s + k) % 24]);
            }
            if (sum < minSleepSum) {
                minSleepSum = sum;
                bestSleepStart = s;
            }
        }
        return new TimezoneEstimate(bestOffset, confPct, totalSlots, bestSleepStart, (bestSleepStart + 7) % 24);
    }

    /** Minimal circular hour distance between two UTC offsets ({@code 0..12} hours). */
    public static int circularHourDiff(int offsetA, int offsetB) {
        int d = Math.floorMod(offsetA - offsetB, 24);
        return Math.min(d, 24 - d);
    }

    public static int[] decodeActiveHours(String raw) {
        int[] out = new int[24];
        if (raw == null || raw.isBlank()) {
            return out;
        }
        String[] parts = raw.split(",");
        int n = Math.min(24, parts.length);
        for (int i = 0; i < n; i++) {
            try {
                out[i] = Math.max(0, Integer.parseInt(parts[i].trim()));
            } catch (NumberFormatException ignored) {
            }
        }
        return out;
    }

    public static String encodeActiveHours(int[] hours) {
        if (hours == null || hours.length != 24) {
            return "";
        }
        StringBuilder sb = new StringBuilder(72);
        for (int i = 0; i < 24; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(Math.max(0, hours[i]));
        }
        return sb.toString();
    }
}
