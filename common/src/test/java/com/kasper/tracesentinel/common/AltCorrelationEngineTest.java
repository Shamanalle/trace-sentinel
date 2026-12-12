package com.kasper.tracesentinel.common;

import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.ClusterInfo;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.ConfidenceTier;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.CorrelationResult;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.CorpusStats;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.IpUsage;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.PairTemporalStats;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.ProfileView;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.StaffRelation;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.TimezoneEstimate;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.IpIntelRecord;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.NetClass;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AltCorrelationEngineTest {

    private static final long BASE_TS = 1_750_000_000_000L;

    private static final class ProfileBuilder {
        private final UUID uuid;
        private String lastName;
        private Set<String> names;
        private long firstSeen = BASE_TS;
        private long lastSeen = BASE_TS + 60_000L;
        private int joins = 5;
        private long accountCreatedAt = 0L;
        private String lastIp = "";
        private final Map<String, IpUsage> ips = new LinkedHashMap<>();
        private Set<String> externalIps = Set.of();
        private String brand = "";
        private boolean brandSpoofed = false;
        private int proto = 0;
        private String hostnameRaw = "";
        private String hostnameNorm = "";
        private Set<String> sessionMods = Set.of();
        private Set<String> lifetimeMods = Set.of();
        private String locale = "";
        private int viewDistance = 0;
        private int skinParts = -1;
        private String mainHand = "";
        private String particleVisibility = "";
        private String chatVisibility = "";
        private boolean chatColors = true;
        private boolean textFiltering = false;
        private boolean allowsListing = true;
        private int sensModePct = -1;
        private double sensRaw = -1.0;
        private double sensConf = 0.0;
        private int sensSamples = 0;
        private int sensStableSessions = 0;
        private long firstPackDlMs = -1L;
        private String firstPackCachedTier = "";
        private long lastPackLoadMs = -1L;
        private boolean voiceInstalled = false;
        private boolean voiceConnected = false;
        private boolean voiceDisabled = false;
        private String loginStartUuid = "";
        private int[] activeHours = new int[24];
        private String linkedTelegram = "";
        private String linkedDiscordId = "";
        private String linkedEmail = "";
        private boolean activeBan = false;
        private String activeBanReason = "";
        private boolean watched = false;
        private long packApplyMs = -1L;
        private int rttMinMs = -1;
        private int rttMedMs = -1;
        private int rttJitterMs = -1;
        private int rttSamples = 0;
        private String handshakeSeq = "";
        private String handshakeSeqHash = "";
        private String loginBotFlags = "";

        ProfileBuilder(UUID uuid, String name) {
            this.uuid = uuid;
            this.lastName = name;
            this.names = Set.of(name);
        }

        ProfileBuilder ip(String ip, long first, long last, int hits) {
            this.lastIp = ip;
            this.ips.put(ip, new IpUsage(first, last, hits));
            return this;
        }

        ProfileBuilder extraIp(String ip, long first, long last, int hits) {
            this.ips.put(ip, new IpUsage(first, last, hits));
            return this;
        }

        ProfileBuilder brand(String brand) {
            this.brand = brand;
            return this;
        }

        ProfileBuilder proto(int proto) {
            this.proto = proto;
            return this;
        }

        ProfileBuilder hostname(String raw) {
            this.hostnameRaw = raw;
            this.hostnameNorm = AltCorrelationEngine.normalizeHostnameStripDot(raw);
            return this;
        }

        ProfileBuilder mods(Set<String> mods) {
            this.sessionMods = mods;
            this.lifetimeMods = mods;
            return this;
        }

        ProfileBuilder defaults() {
            this.brand = "fabric";
            this.proto = 765;
            this.hostnameRaw = "play.example.org:25565";
            this.hostnameNorm = "play.example.org";
            this.locale = "en_us";
            this.viewDistance = 12;
            this.skinParts = 0x7F;
            this.mainHand = "RIGHT";
            this.particleVisibility = "ALL";
            this.chatVisibility = "FULL";
            this.chatColors = true;
            this.textFiltering = false;
            this.allowsListing = true;
            this.sensModePct = 100;
            this.sensRaw = 100.0;
            this.sensConf = 0.98;
            this.sensSamples = 100;
            this.sensStableSessions = 3;
            return this;
        }

        ProfileBuilder locale(String locale) {
            this.locale = locale;
            return this;
        }

        ProfileBuilder viewDistance(int vd) {
            this.viewDistance = vd;
            return this;
        }

        ProfileBuilder skinParts(int mask) {
            this.skinParts = mask;
            return this;
        }

        ProfileBuilder mainHand(String hand) {
            this.mainHand = hand;
            return this;
        }

        ProfileBuilder particleVisibility(String vis) {
            this.particleVisibility = vis;
            return this;
        }

        ProfileBuilder chatFlags(String vis, boolean colors, boolean filtering, boolean listing) {
            this.chatVisibility = vis;
            this.chatColors = colors;
            this.textFiltering = filtering;
            this.allowsListing = listing;
            return this;
        }

        ProfileBuilder sensitivity(int pct, double raw, double conf, int samples, int stableSessions) {
            this.sensModePct = pct;
            this.sensRaw = raw;
            this.sensConf = conf;
            this.sensSamples = samples;
            this.sensStableSessions = stableSessions;
            return this;
        }

        ProfileBuilder firstPack(long dlMs, String tier) {
            this.firstPackDlMs = dlMs;
            this.firstPackCachedTier = tier;
            return this;
        }

        ProfileBuilder createdAt(long ts) {
            this.accountCreatedAt = ts;
            return this;
        }

        ProfileBuilder activeHours(int[] hours) {
            this.activeHours = hours;
            return this;
        }

        ProfileBuilder telegram(String handle) {
            this.linkedTelegram = handle;
            return this;
        }

        ProfileBuilder discord(String id) {
            this.linkedDiscordId = id;
            return this;
        }

        ProfileBuilder email(String email) {
            this.linkedEmail = email;
            return this;
        }

        ProfileBuilder loginStartUuid(String id) {
            this.loginStartUuid = id;
            return this;
        }

        ProfileBuilder banned(String reason) {
            this.activeBan = true;
            this.activeBanReason = reason;
            return this;
        }

        ProfileBuilder watched() {
            this.watched = true;
            return this;
        }

        ProfileBuilder packApplyMs(long ms) {
            this.packApplyMs = ms;
            return this;
        }

        ProfileBuilder rtt(int minMs, int medMs, int jitterMs, int samples) {
            this.rttMinMs = minMs;
            this.rttMedMs = medMs;
            this.rttJitterMs = jitterMs;
            this.rttSamples = samples;
            return this;
        }

        ProfileBuilder handshake(String seq, String hash, String flags) {
            this.handshakeSeq = seq;
            this.handshakeSeqHash = hash;
            this.loginBotFlags = flags;
            return this;
        }

        ProfileView build() {
            return new ProfileView(
                    uuid, lastName, names, firstSeen, lastSeen, joins, accountCreatedAt,
                    lastIp, Map.copyOf(ips), externalIps, brand, brandSpoofed, proto,
                    hostnameRaw, hostnameNorm, sessionMods, lifetimeMods,
                    locale, viewDistance, skinParts, mainHand, particleVisibility,
                    chatVisibility, chatColors, textFiltering, allowsListing,
                    sensModePct, sensRaw, sensConf, sensSamples, sensStableSessions,
                    firstPackDlMs, firstPackCachedTier, lastPackLoadMs,
                    voiceInstalled, voiceConnected, voiceDisabled, loginStartUuid,
                    activeHours, linkedTelegram, linkedDiscordId, linkedEmail,
                    activeBan, activeBanReason, watched,
                    packApplyMs, rttMinMs, rttMedMs, rttJitterMs, rttSamples,
                    handshakeSeq, handshakeSeqHash, loginBotFlags
            );
        }
    }

    private static IpIntelRecord intel(String ip, String country, String city, String asn, String org, NetClass nc) {
        return new IpIntelRecord(
                ip, country, city, asn, org, "", nc,
                nc == NetClass.VPN_HOSTING,
                nc == NetClass.VPN_HOSTING,
                nc == NetClass.MOBILE_CGNAT,
                BASE_TS
        );
    }

    @Test
    void idfRarityWeightingKeepsUniversalDefaultsLowAndRareMatchesHigh() {
        // Boilerplate namespaces must be stripped by extractCleanModNamespaces
        Set<String> cleaned = AltCorrelationEngine.extractCleanModNamespaces(List.of(
                "minecraft:brand", "voicechat:secret", "vv:main", "fabric-api:net",
                "fabric:registry", "velocity:player_info", "bungeecord:main",
                "litematica:sync", "tweakeroo:cfg"
        ));
        assertEquals(Set.of("litematica", "tweakeroo"), cleaned);

        // Enforce 256-channel and 96-char bounds
        List<String> flooded = new ArrayList<>();
        for (int i = 0; i < 400; i++) {
            flooded.add("mod" + i + ":channel");
        }
        assertEquals(AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE,
                AltCorrelationEngine.extractCleanModNamespaces(flooded).size());

        // Build 30-profile server corpus where universal defaults dominate
        List<ProfileView> corpusProfiles = new ArrayList<>();
        for (int i = 0; i < 28; i++) {
            corpusProfiles.add(new ProfileBuilder(UUID.randomUUID(), "Regular" + i)
                    .defaults()
                    .ip("198.51." + (10 + i) + ".5", BASE_TS, BASE_TS + 1000, 3)
                    .build());
        }
        ProfileView defA = new ProfileBuilder(UUID.randomUUID(), "PlayerAlpha")
                .defaults()
                .ip("203.0.113.10", BASE_TS, BASE_TS + 1000, 3)
                .mods(AltCorrelationEngine.extractCleanModNamespaces(List.of("voicechat:a", "vv:b", "fabric-api:c")))
                .build();
        ProfileView defB = new ProfileBuilder(UUID.randomUUID(), "PlayerBravo")
                .defaults()
                .ip("192.0.2.99", BASE_TS, BASE_TS + 1000, 3)
                .mods(AltCorrelationEngine.extractCleanModNamespaces(List.of("voicechat:a", "vv:b", "fabric-api:c")))
                .build();
        corpusProfiles.add(defA);
        corpusProfiles.add(defB);

        CorpusStats corpus = CorpusStats.build(corpusProfiles, Map.of());
        CorrelationResult defaultPair = AltCorrelationEngine.compare(defA, defB, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);

        assertTrue(defaultPair.score() <= 15, "Universal defaults must score very low, got: " + defaultPair);
        assertEquals(ConfidenceTier.UNRELATED, defaultPair.tier());
        assertFalse(defaultPair.sameNonDefaultSens());

        // Contrast: two players sharing rare modpack + rare sensitivity + rare non-default settings + rare brand
        ProfileView rareA = new ProfileBuilder(UUID.randomUUID(), "RareOne")
                .brand("lunarclient").proto(763).hostname("alt-node.example.org:25566")
                .mods(Set.of("litematica", "tweakeroo", "minihud", "malilib"))
                .locale("pl_pl").viewDistance(19).skinParts(0x51).mainHand("LEFT")
                .particleVisibility("MINIMAL").chatFlags("SYSTEM", false, true, false)
                .sensitivity(73, 73.0, 0.97, 100, 3)
                .build();
        ProfileView rareB = new ProfileBuilder(UUID.randomUUID(), "RareTwo")
                .brand("lunarclient").proto(763).hostname("alt-node.example.org:25566")
                .mods(Set.of("litematica", "tweakeroo", "minihud", "malilib"))
                .locale("pl_pl").viewDistance(19).skinParts(0x51).mainHand("LEFT")
                .particleVisibility("MINIMAL").chatFlags("SYSTEM", false, true, false)
                .sensitivity(73, 73.0, 0.96, 100, 3)
                .build();

        List<ProfileView> withRare = new ArrayList<>(corpusProfiles);
        withRare.add(rareA);
        withRare.add(rareB);
        CorpusStats corpus2 = CorpusStats.build(withRare, Map.of());
        CorrelationResult rareMatch = AltCorrelationEngine.compare(rareA, rareB, corpus2, PairTemporalStats.EMPTY, StaffRelation.NONE);

        assertTrue(rareMatch.score() >= 75, "Rare multi-signal fingerprint must reach HIGH/CONFIRMED, got: " + rareMatch);
        assertTrue(rareMatch.tier() == ConfidenceTier.HIGH || rareMatch.tier() == ConfidenceTier.CONFIRMED);
        assertTrue(rareMatch.sameNonDefaultSens());
    }

    @Test
    void trueC2sBrandSpoofDetection() {
        assertTrue(AltCorrelationEngine.isTrueC2sBrandSpoof("vanilla", List.of("fabric:xyz")));
        assertTrue(AltCorrelationEngine.isTrueC2sBrandSpoof("VANILLA", List.of("minecraft:brand", "meteor:sync")));
        assertFalse(AltCorrelationEngine.isTrueC2sBrandSpoof("vanilla",
                List.of("minecraft:brand", "minecraft:register", "velocity:player_info", "bungeecord:main")));
        assertFalse(AltCorrelationEngine.isTrueC2sBrandSpoof("fabric", List.of("fabric:xyz")));
        assertFalse(AltCorrelationEngine.isTrueC2sBrandSpoof("vanilla", List.of()));
        assertFalse(AltCorrelationEngine.isTrueC2sBrandSpoof(null, List.of("fabric:xyz")));
    }

    @Test
    void deterministicHardLinksAlwaysConfirm() {
        CorpusStats corpus = CorpusStats.build(List.of(), Map.of());

        // Telegram
        ProfileView tgA = new ProfileBuilder(UUID.randomUUID(), "TgOne").telegram("shaman_user").build();
        ProfileView tgB = new ProfileBuilder(UUID.randomUUID(), "TgTwo").telegram("SHAMAN_USER").build();
        CorrelationResult tgRes = AltCorrelationEngine.compare(tgA, tgB, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(tgRes.hardLinked());
        assertEquals(ConfidenceTier.CONFIRMED, tgRes.tier());
        assertTrue(tgRes.pros().stream().anyMatch(e -> e.code().equals("HARD_TELEGRAM")));

        // Discord
        ProfileView dcA = new ProfileBuilder(UUID.randomUUID(), "DcOne").discord("123456789012345678").build();
        ProfileView dcB = new ProfileBuilder(UUID.randomUUID(), "DcTwo").discord("123456789012345678").build();
        CorrelationResult dcRes = AltCorrelationEngine.compare(dcA, dcB, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(dcRes.hardLinked());
        assertEquals(ConfidenceTier.CONFIRMED, dcRes.tier());
        assertTrue(dcRes.pros().stream().anyMatch(e -> e.code().equals("HARD_DISCORD")));

        // Email
        ProfileView emA = new ProfileBuilder(UUID.randomUUID(), "EmOne").email("user@example.com").build();
        ProfileView emB = new ProfileBuilder(UUID.randomUUID(), "EmTwo").email("USER@example.com").build();
        CorrelationResult emRes = AltCorrelationEngine.compare(emA, emB, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(emRes.hardLinked());
        assertEquals(ConfidenceTier.CONFIRMED, emRes.tier());
        assertTrue(emRes.pros().stream().anyMatch(e -> e.code().equals("HARD_EMAIL")));

        // Non-offline LoginStart UUID
        String clientUuid = UUID.randomUUID().toString();
        ProfileView lsA = new ProfileBuilder(UUID.randomUUID(), "LsOne").loginStartUuid(clientUuid).build();
        ProfileView lsB = new ProfileBuilder(UUID.randomUUID(), "LsTwo").loginStartUuid(clientUuid).build();
        CorrelationResult lsRes = AltCorrelationEngine.compare(lsA, lsB, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(lsRes.hardLinked());
        assertEquals(ConfidenceTier.CONFIRMED, lsRes.tier());
        assertTrue(lsRes.pros().stream().anyMatch(e -> e.code().equals("HARD_LOGIN_UUID")));
    }

    @Test
    void counterSignal1_coOnlineCapsScoreAndSeparatesSiblingsUnlessHardLinked() {
        String homeIp = "198.51.100.55";
        ProfileView sibA = new ProfileBuilder(UUID.randomUUID(), "SiblingA")
                .ip(homeIp, BASE_TS, BASE_TS + 10_000, 10)
                .mods(Set.of("litematica", "minihud", "tweakeroo"))
                .sensitivity(73, 73.0, 0.98, 100, 3)
                .build();
        ProfileView sibB = new ProfileBuilder(UUID.randomUUID(), "SiblingB")
                .ip(homeIp, BASE_TS + 1000, BASE_TS + 12_000, 10)
                .mods(Set.of("litematica", "minihud", "tweakeroo"))
                .sensitivity(73, 73.0, 0.98, 100, 3)
                .build();
        Map<String, IpIntelRecord> intelMap = Map.of(
                homeIp, intel(homeIp, "US", "Seattle", "AS64500", "Local Fiber", NetClass.RESIDENTIAL_DEDICATED)
        );
        CorpusStats corpus = CorpusStats.build(List.of(sibA, sibB), intelMap);

        // Baseline without co-online -> CONFIRMED (>= 90)
        CorrelationResult withoutCo = AltCorrelationEngine.compare(sibA, sibB, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(withoutCo.score() >= 90);
        assertEquals(ConfidenceTier.CONFIRMED, withoutCo.tier());

        // CO-ONLINE >= 60s -> -45 penalty + hard cap at 45% + CO_ONLINE_SEPARATED
        PairTemporalStats co60 = new PairTemporalStats(60L, 1, 0, Long.MAX_VALUE, 0);
        CorrelationResult separatedByTime = AltCorrelationEngine.compare(sibA, sibB, corpus, co60, StaffRelation.NONE);
        assertTrue(separatedByTime.coOnlineSeparated());
        assertTrue(separatedByTime.score() <= 45, "Score must be capped at <= 45, got " + separatedByTime.score());
        assertEquals(ConfidenceTier.CO_ONLINE_SEPARATED, separatedByTime.tier());
        assertTrue(separatedByTime.contras().stream().anyMatch(e -> e.code().equals("CO_ONLINE_STRONG") && e.points() == -45));

        // CO-ONLINE >= 3 episodes (even with < 60s) -> ALSO caps and separates
        PairTemporalStats co3ep = new PairTemporalStats(30L, 3, 0, Long.MAX_VALUE, 0);
        CorrelationResult separatedByEpisodes = AltCorrelationEngine.compare(sibA, sibB, corpus, co3ep, StaffRelation.NONE);
        assertTrue(separatedByEpisodes.coOnlineSeparated());
        assertTrue(separatedByEpisodes.score() <= 45);
        assertEquals(ConfidenceTier.CO_ONLINE_SEPARATED, separatedByEpisodes.tier());

        // Hard-linked pair + CO-ONLINE: applies -45 penalty, does NOT set CO_ONLINE_SEPARATED, remains CONFIRMED
        ProfileView hardA = new ProfileBuilder(UUID.randomUUID(), "HardA")
                .ip(homeIp, BASE_TS, BASE_TS + 10_000, 5).telegram("owner_tg").build();
        ProfileView hardB = new ProfileBuilder(UUID.randomUUID(), "HardB")
                .ip(homeIp, BASE_TS + 1000, BASE_TS + 12_000, 5).telegram("owner_tg").build();
        CorrelationResult hardWithCo = AltCorrelationEngine.compare(hardA, hardB, corpus, co60, StaffRelation.NONE);
        assertTrue(hardWithCo.hardLinked());
        assertFalse(hardWithCo.coOnlineSeparated());
        assertEquals(ConfidenceTier.CONFIRMED, hardWithCo.tier());
        assertTrue(hardWithCo.contras().stream().anyMatch(e -> e.code().equals("CO_ONLINE_STRONG")));
    }

    @Test
    void counterSignal2_cgnatAndVpnDiscountsAndLog2AccountDecay() {
        long farApart = BASE_TS + 10L * 24 * 3_600_000L; // > 24h apart so base IP scores are isolated

        // 1. RESIDENTIAL_DEDICATED (+42) vs MOBILE_CGNAT (+12) vs VPN_HOSTING (+10)
        assertEquals(42, sharedIpOnlyScore("198.51.100.1", NetClass.RESIDENTIAL_DEDICATED, 2, BASE_TS, farApart));
        assertEquals(48, sharedIpOnlyScore("198.51.100.2", NetClass.RESIDENTIAL_DEDICATED, 2, BASE_TS, BASE_TS + 60_000L)); // +6 <24h
        assertEquals(12, sharedIpOnlyScore("172.58.10.1", NetClass.MOBILE_CGNAT, 2, BASE_TS, BASE_TS + 60_000L));          // no <24h boost
        assertEquals(10, sharedIpOnlyScore("65.108.14.1", NetClass.VPN_HOSTING, 2, BASE_TS, BASE_TS + 60_000L));           // no <24h boost

        // 2. log2 decay when >= 4 accounts share the IP
        // 8 accounts on RESIDENTIAL_DEDICATED -> round(42 / log2(8)) = round(42 / 3) = 14
        assertEquals(14, sharedIpOnlyScore("198.51.100.3", NetClass.RESIDENTIAL_DEDICATED, 8, BASE_TS, farApart));
        // 16 accounts on MOBILE_CGNAT -> max(4, round(12 / log2(16))) = max(4, 3) = 4
        assertEquals(4, sharedIpOnlyScore("172.58.10.2", NetClass.MOBILE_CGNAT, 16, BASE_TS, BASE_TS + 60_000L));
        // 16 accounts on VPN_HOSTING -> max(4, round(10 / 4)) = 4
        assertEquals(4, sharedIpOnlyScore("65.108.14.2", NetClass.VPN_HOSTING, 16, BASE_TS, BASE_TS + 60_000L));
    }

    private static int sharedIpOnlyScore(String ip, NetClass netClass, int totalAccountsOnIp, long tsA, long tsB) {
        List<ProfileView> profiles = new ArrayList<>();
        ProfileView a = new ProfileBuilder(UUID.randomUUID(), "UserA").ip(ip, tsA, tsA, 1).build();
        ProfileView b = new ProfileBuilder(UUID.randomUUID(), "UserB").ip(ip, tsB, tsB, 1).build();
        profiles.add(a);
        profiles.add(b);
        for (int i = 2; i < totalAccountsOnIp; i++) {
            profiles.add(new ProfileBuilder(UUID.randomUUID(), "Extra" + i).ip(ip, tsA, tsA, 1).build());
        }
        Map<String, IpIntelRecord> intelMap = Map.of(ip, intel(ip, "US", "Austin", "AS64500", "ISP", netClass));
        CorpusStats corpus = CorpusStats.build(profiles, intelMap);
        return AltCorrelationEngine.compare(a, b, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE).score();
    }

    @Test
    void counterSignal3_residentialGeoContradictionDisabledWhenEitherSideUsesVpnOrMobile() {
        String ipUs = "198.51.100.10";
        String ipDeBerlin = "203.0.113.20";
        String ipDeMunich = "192.0.2.30";
        String ipVpn = "65.108.14.9";
        String ipMob = "172.58.10.5";

        Map<String, IpIntelRecord> intelMap = Map.of(
                ipUs, intel(ipUs, "US", "New York", "AS7922", "Comcast", NetClass.RESIDENTIAL_DYNAMIC),
                ipDeBerlin, intel(ipDeBerlin, "DE", "Berlin", "AS3320", "Deutsche Telekom", NetClass.RESIDENTIAL_DYNAMIC),
                ipDeMunich, intel(ipDeMunich, "DE", "Munich", "AS64501", "M-net", NetClass.RESIDENTIAL_DEDICATED),
                ipVpn, intel(ipVpn, "DE", "Falkenstein", "AS24940", "Hetzner", NetClass.VPN_HOSTING),
                ipMob, intel(ipMob, "US", "Chicago", "AS21928", "T-Mobile", NetClass.MOBILE_CGNAT)
        );

        // Clean residential in different countries -> -20 (GEO_DIFF_COUNTRY)
        ProfileView pUs = new ProfileBuilder(UUID.randomUUID(), "UsPlayer").ip(ipUs, BASE_TS, BASE_TS, 1).build();
        ProfileView pDeBerlin = new ProfileBuilder(UUID.randomUUID(), "BerlinPlayer").ip(ipDeBerlin, BASE_TS, BASE_TS, 1).build();
        ProfileView pDeMunich = new ProfileBuilder(UUID.randomUUID(), "MunichPlayer").ip(ipDeMunich, BASE_TS, BASE_TS, 1).build();

        CorpusStats corpus = CorpusStats.build(List.of(pUs, pDeBerlin, pDeMunich), intelMap);

        CorrelationResult diffCountry = AltCorrelationEngine.compare(pUs, pDeBerlin, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(diffCountry.contras().stream().anyMatch(e -> e.code().equals("GEO_DIFF_COUNTRY") && e.points() == -20));

        // Clean residential in different cities & ISPs -> -12 (GEO_DIFF_CITY_ISP)
        CorrelationResult diffCityIsp = AltCorrelationEngine.compare(pDeBerlin, pDeMunich, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(diffCityIsp.contras().stream().anyMatch(e -> e.code().equals("GEO_DIFF_CITY_ISP") && e.points() == -12));

        // If EITHER side has ever used VPN_HOSTING -> ZERO geo penalty
        ProfileView pUsWithVpnHistory = new ProfileBuilder(UUID.randomUUID(), "UsVpn")
                .ip(ipUs, BASE_TS, BASE_TS, 1)
                .extraIp(ipVpn, BASE_TS - 10_000, BASE_TS - 5_000, 1)
                .build();
        CorpusStats corpusVpn = CorpusStats.build(List.of(pUsWithVpnHistory, pDeBerlin), intelMap);
        CorrelationResult withVpn = AltCorrelationEngine.compare(pUsWithVpnHistory, pDeBerlin, corpusVpn, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(withVpn.contras().stream().noneMatch(e -> e.code().startsWith("GEO_")),
                "Geo contradiction must be disabled when either side has ever used VPN_HOSTING");

        // If EITHER side has ever used MOBILE_CGNAT -> ZERO geo penalty
        ProfileView pDeWithMobileHistory = new ProfileBuilder(UUID.randomUUID(), "DeMob")
                .ip(ipDeBerlin, BASE_TS, BASE_TS, 1)
                .extraIp(ipMob, BASE_TS - 10_000, BASE_TS - 5_000, 1)
                .build();
        CorpusStats corpusMob = CorpusStats.build(List.of(pUs, pDeWithMobileHistory), intelMap);
        CorrelationResult withMob = AltCorrelationEngine.compare(pUs, pDeWithMobileHistory, corpusMob, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(withMob.contras().stream().noneMatch(e -> e.code().startsWith("GEO_")),
                "Geo contradiction must be disabled when either side has ever used MOBILE_CGNAT");
    }

    @Test
    void connectedComponentClusterTransitiveExcludesCoOnlineTracksBansAndCapsAt32() {
        // Transitive chain A - B - C (A-B share IP1 + rare mods; B-C share IP2 + rare sens; A & C share neither)
        // Plus D connected to B via same IP1 + mods, but CO_ONLINE_SEPARATED!
        // Plus unrelated E.
        String ip1 = "198.51.100.11";
        String ip2 = "203.0.113.22";
        String ip3 = "192.0.2.33";
        UUID idA = UUID.randomUUID();
        UUID idB = UUID.randomUUID();
        UUID idC = UUID.randomUUID();
        UUID idD = UUID.randomUUID();
        UUID idE = UUID.randomUUID();

        ProfileView a = new ProfileBuilder(idA, "RingA")
                .ip(ip1, BASE_TS, BASE_TS + 1000, 5)
                .brand("alphaclient")
                .mods(Set.of("litematica", "tweakeroo", "minihud"))
                .sensitivity(73, 73.0, 0.97, 100, 2)
                .build();
        ProfileView b = new ProfileBuilder(idB, "RingB")
                .ip(ip1, BASE_TS + 2000, BASE_TS + 3000, 5)
                .extraIp(ip2, BASE_TS + 4000, BASE_TS + 5000, 5)
                .brand("customlauncher").proto(765).hostname("secret.node:25566")
                .mods(Set.of("litematica", "tweakeroo", "minihud"))
                .sensitivity(73, 73.0, 0.97, 100, 2)
                .watched()
                .build();
        ProfileView c = new ProfileBuilder(idC, "BannedRingC")
                .ip(ip2, BASE_TS + 6000, BASE_TS + 7000, 5)
                .sensitivity(73, 73.0, 0.97, 100, 2)
                .brand("customlauncher").proto(765).hostname("secret.node:25566")
                .banned("Griefing")
                .build();
        ProfileView d = new ProfileBuilder(idD, "CoOnlineSiblingD")
                .ip(ip1, BASE_TS + 2000, BASE_TS + 3000, 5)
                .mods(Set.of("litematica", "tweakeroo", "minihud"))
                .sensitivity(73, 73.0, 0.97, 100, 2)
                .build();
        ProfileView e = new ProfileBuilder(idE, "UnrelatedE")
                .ip(ip3, BASE_TS, BASE_TS + 1000, 5)
                .defaults()
                .build();

        Map<UUID, ProfileView> all = new LinkedHashMap<>();
        all.put(idA, a);
        all.put(idB, b);
        all.put(idC, c);
        all.put(idD, d);
        all.put(idE, e);

        Map<String, IpIntelRecord> intelMap = Map.of(
                ip1, intel(ip1, "US", "Denver", "AS64500", "Fiber1", NetClass.RESIDENTIAL_DEDICATED),
                ip2, intel(ip2, "US", "Denver", "AS64500", "Fiber1", NetClass.RESIDENTIAL_DEDICATED),
                ip3, intel(ip3, "JP", "Tokyo", "AS4713", "NTT", NetClass.RESIDENTIAL_DYNAMIC)
        );
        CorpusStats corpus = CorpusStats.build(all.values(), intelMap);

        // Verify direct edge A-C is below threshold while A-B and B-C are >= 75
        assertTrue(AltCorrelationEngine.compare(a, b, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE).score() >= AltCorrelationEngine.CLUSTER_EDGE_THRESHOLD);
        assertTrue(AltCorrelationEngine.compare(b, c, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE).score() >= AltCorrelationEngine.CLUSTER_EDGE_THRESHOLD);
        assertTrue(AltCorrelationEngine.compare(a, c, corpus, PairTemporalStats.EMPTY, StaffRelation.NONE).score() < AltCorrelationEngine.CLUSTER_EDGE_THRESHOLD);

        AltCorrelationEngine.TemporalLookup temporal = (u1, u2) -> {
            if (u1.equals(idD) || u2.equals(idD)) {
                return new PairTemporalStats(180L, 4, 0, Long.MAX_VALUE, 0);
            }
            return PairTemporalStats.EMPTY;
        };

        ClusterInfo cluster = AltCorrelationEngine.findCluster(idA, all, corpus, temporal, null);
        assertEquals(Set.of(idA, idB, idC), cluster.members(),
                "Transitive cluster must include A, B, C and exclude CO_ONLINE D and unrelated E");
        assertTrue(cluster.maxEdgeScore() >= AltCorrelationEngine.CLUSTER_EDGE_THRESHOLD);
        assertTrue(cluster.hasBannedMember());
        assertEquals(List.of("BannedRingC"), cluster.bannedNames());
        assertTrue(cluster.hasWatchedMember());

        // Cap at MAX_CLUSTER_SIZE = 32
        Map<UUID, ProfileView> hugeRing = new LinkedHashMap<>();
        UUID firstId = null;
        for (int i = 0; i < 45; i++) {
            UUID uid = UUID.randomUUID();
            if (firstId == null) {
                firstId = uid;
            }
            hugeRing.put(uid, new ProfileBuilder(uid, "Bot" + i).telegram("bot_farmer").build());
        }
        CorpusStats hugeCorpus = CorpusStats.build(hugeRing.values(), Map.of());
        ClusterInfo capped = AltCorrelationEngine.findCluster(firstId, hugeRing, hugeCorpus, null, null);
        assertEquals(AltCorrelationEngine.MAX_CLUSTER_SIZE, capped.members().size());
    }

    @Test
    void handoffPackCacheActiveHoursNicknameAndStaffOverrides() {
        String ipA = "198.51.100.10";
        String ipB = "198.51.100.25"; // Same /24 residential subnet
        Map<String, IpIntelRecord> intelMap = Map.of(
                ipA, intel(ipA, "US", "Boston", "AS64500", "HomeNet", NetClass.RESIDENTIAL_DEDICATED),
                ipB, intel(ipB, "US", "Boston", "AS64500", "HomeNet", NetClass.RESIDENTIAL_DEDICATED),
                "203.0.113.5", intel("203.0.113.5", "DE", "Berlin", "AS3320", "Telekom", NetClass.RESIDENTIAL_DYNAMIC)
        );

        int[] nightHours = new int[24];
        int[] dayHours = new int[24];
        for (int h = 0; h < 6; h++) {
            nightHours[h] = 15; // 90 slots = 15h
        }
        for (int h = 12; h < 18; h++) {
            dayHours[h] = 15; // 90 slots = 15h
        }

        // Cosine similarity verification
        assertEquals(1.0, AltCorrelationEngine.activeHoursCosine(nightHours, nightHours), 1e-6);
        assertEquals(0.0, AltCorrelationEngine.activeHoursCosine(nightHours, dayHours), 1e-6);
        assertEquals(-1.0, AltCorrelationEngine.activeHoursCosine(new int[24], nightHours));

        // Nickname similarity verification
        assertTrue(AltCorrelationEngine.isSimilarNickname("ShadowHunter1", "ShadowHunter2"));
        assertTrue(AltCorrelationEngine.isSimilarNickname("DarkKnight", "DarkKnights"));
        assertFalse(AltCorrelationEngine.isSimilarNickname("Alex", "Alex2"));
        assertFalse(AltCorrelationEngine.isSimilarNickname("SameName", "SameName"));
        assertFalse(AltCorrelationEngine.isSimilarNickname("AlphaPlayer", "ZebraGamer"));

        // Combined corroboration: same /24 subnet + fast handoff + STRONG first-join pack cache + matching active hours + similar nickname
        ProfileView p1 = new ProfileBuilder(UUID.randomUUID(), "ShadowHunter1")
                .ip(ipA, BASE_TS, BASE_TS + 1000, 2)
                .createdAt(BASE_TS)
                .activeHours(nightHours)
                .firstPack(45L, "STRONG")
                .build();
        ProfileView p2 = new ProfileBuilder(UUID.randomUUID(), "ShadowHunter2")
                .ip(ipB, BASE_TS + 1500, BASE_TS + 3000, 2)
                .createdAt(BASE_TS + 10 * 60_000L) // within 30 min -> +8 BATCH_REGISTRATION
                .activeHours(nightHours)
                .build();

        CorpusStats corpus = CorpusStats.build(List.of(p1, p2), intelMap);
        PairTemporalStats fastHandoff = new PairTemporalStats(0L, 0, 1, 25_000L, 1);
        CorrelationResult res = AltCorrelationEngine.compare(p1, p2, corpus, fastHandoff, StaffRelation.NONE);

        assertTrue(res.sameSubnet());
        assertTrue(res.pros().stream().anyMatch(e -> e.code().equals("SUBNET_IPV4_24")));
        assertTrue(res.pros().stream().anyMatch(e -> e.code().equals("HANDOFF") && e.points() == 18));
        assertTrue(res.pros().stream().anyMatch(e -> e.code().equals("BATCH_REGISTRATION") && e.points() == 8));
        assertTrue(res.pros().stream().anyMatch(e -> e.code().equals("ACTIVE_HOURS_MATCH") && e.points() == 3));
        assertTrue(res.pros().stream().anyMatch(e -> e.code().equals("PACK_CACHE_STRONG") && e.points() == 15));
        assertTrue(res.pros().stream().anyMatch(e -> e.code().equals("NICKNAME_SIMILAR") && e.points() == 8));

        // Pack cache & handoff gating: when geo-contradicted and uncorroborated, neither PACK_CACHE nor HANDOFF fires
        ProfileView pRemote = new ProfileBuilder(UUID.randomUUID(), "ShadowHunter3")
                .ip("203.0.113.5", BASE_TS, BASE_TS + 1000, 2)
                .activeHours(dayHours)
                .firstPack(60L, "STRONG")
                .build();
        CorpusStats corpusRemote = CorpusStats.build(List.of(p1, pRemote), intelMap);
        CorrelationResult gated = AltCorrelationEngine.compare(p1, pRemote, corpusRemote, fastHandoff, StaffRelation.NONE);
        assertTrue(gated.pros().stream().noneMatch(e -> e.code().startsWith("PACK_CACHE")));
        assertTrue(gated.pros().stream().noneMatch(e -> e.code().equals("HANDOFF")));
        assertTrue(gated.contras().stream().anyMatch(e -> e.code().equals("GEO_DIFF_COUNTRY")));
        assertTrue(gated.contras().stream().anyMatch(e -> e.code().equals("ACTIVE_HOURS_DIFF") && e.points() == -6));

        // StaffRelation manual overrides
        CorrelationResult sameOverride = AltCorrelationEngine.compare(p1, pRemote, corpusRemote, PairTemporalStats.EMPTY, StaffRelation.SAME_PERSON);
        assertEquals(100, sameOverride.score());
        assertEquals(ConfidenceTier.CONFIRMED, sameOverride.tier());
        assertTrue(sameOverride.hardLinked());

        CorrelationResult diffOverride = AltCorrelationEngine.compare(p1, p2, corpus, fastHandoff, StaffRelation.DIFFERENT_PEOPLE);
        assertEquals(0, diffOverride.score());
        assertEquals(ConfidenceTier.CO_ONLINE_SEPARATED, diffOverride.tier());
        assertTrue(diffOverride.coOnlineSeparated());

        // rankMatches sorts descending by score and excludes self
        List<CorrelationResult> ranked = AltCorrelationEngine.rankMatches(
                p1, List.of(p1, p2, pRemote), corpusRemote, (a, b) -> fastHandoff, null, 10
        );
        assertFalse(ranked.isEmpty());
        assertEquals(p2.uuid(), ranked.get(0).otherUuid());
    }

    private static int[] syntheticHoursForUtcOffset(int utcOffsetHours) {
        // Peak evening play 17-22 local, quiet sleep 02-07 local
        int[] localPattern = {
                2, 1, 0, 0, 0, 0, 0, 0,
                1, 2, 4, 6, 7, 8, 9, 10,
                12, 15, 18, 20, 20, 18, 14, 8
        };
        int[] utcHours = new int[24];
        for (int utc = 0; utc < 24; utc++) {
            int local = Math.floorMod(utc + utcOffsetHours, 24);
            utcHours[utc] = localPattern[local];
        }
        return utcHours;
    }

    @Test
    void timezoneEstimationAndAdaptiveCorpusIdfAcrossUsAndCisRegions() {
        // Circular hour distance wraps cleanly across UTC-11 / UTC+12
        assertEquals(0, AltCorrelationEngine.circularHourDiff(3, 3));
        assertEquals(1, AltCorrelationEngine.circularHourDiff(-11, 12));
        assertEquals(8, AltCorrelationEngine.circularHourDiff(-5, 3));
        assertEquals(10, AltCorrelationEngine.circularHourDiff(-5, 9));

        // Insufficient slots (< 24) -> UNKNOWN
        int[] sparse = new int[24];
        sparse[18] = 5;
        sparse[19] = 5;
        assertFalse(AltCorrelationEngine.estimateTimezone(sparse).isAvailable());

        // Accurate UTC offset recovery across US East (-5), Moscow (+3), and Tokyo (+9)
        int[] hoursUsEast = syntheticHoursForUtcOffset(-5);
        int[] hoursMoscow = syntheticHoursForUtcOffset(3);
        int[] hoursTokyo = syntheticHoursForUtcOffset(9);

        TimezoneEstimate estUs = AltCorrelationEngine.estimateTimezone(hoursUsEast);
        TimezoneEstimate estMsk = AltCorrelationEngine.estimateTimezone(hoursMoscow);
        TimezoneEstimate estTyo = AltCorrelationEngine.estimateTimezone(hoursTokyo);

        assertTrue(estUs.isConfident(), "US East timezone estimate must be confident: " + estUs);
        assertTrue(estMsk.isConfident(), "Moscow timezone estimate must be confident: " + estMsk);
        assertTrue(estTyo.isConfident(), "Tokyo timezone estimate must be confident: " + estTyo);
        assertTrue(AltCorrelationEngine.circularHourDiff(estUs.utcOffsetHours(), -5) <= 1, "Expected ~UTC-5, got " + estUs);
        assertTrue(AltCorrelationEngine.circularHourDiff(estMsk.utcOffsetHours(), 3) <= 1, "Expected ~UTC+3, got " + estMsk);
        assertTrue(AltCorrelationEngine.circularHourDiff(estTyo.utcOffsetHours(), 9) <= 1, "Expected ~UTC+9, got " + estTyo);

        // 1. US-East server corpus: UTC-5 is dominant (scores 0), UTC+9 is rare (scores TIMEZONE_RARE_MATCH)
        List<ProfileView> usCorpusList = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            usCorpusList.add(new ProfileBuilder(UUID.randomUUID(), "UsPlayer" + i)
                    .ip("198.51." + (10 + i) + ".1", BASE_TS, BASE_TS + 1000, 3)
                    .activeHours(hoursUsEast)
                    .build());
        }
        ProfileView usA = new ProfileBuilder(UUID.randomUUID(), "DomUsA")
                .ip("198.51.200.1", BASE_TS, BASE_TS + 1000, 3).activeHours(hoursUsEast).build();
        ProfileView usB = new ProfileBuilder(UUID.randomUUID(), "DomUsB")
                .ip("198.51.200.2", BASE_TS, BASE_TS + 1000, 3).activeHours(hoursUsEast).build();
        ProfileView jpA = new ProfileBuilder(UUID.randomUUID(), "RareJpA")
                .ip("203.0.113.10", BASE_TS, BASE_TS + 1000, 3).activeHours(hoursTokyo).build();
        ProfileView jpB = new ProfileBuilder(UUID.randomUUID(), "RareJpB")
                .ip("203.0.113.11", BASE_TS, BASE_TS + 1000, 3).activeHours(hoursTokyo).build();
        usCorpusList.addAll(List.of(usA, usB, jpA, jpB));

        CorpusStats usCorpus = CorpusStats.build(usCorpusList, Map.of());
        assertTrue(usCorpus.isDominantTimezone(estUs.utcOffsetHours()));
        assertFalse(usCorpus.isDominantTimezone(estTyo.utcOffsetHours()));

        CorrelationResult usPair = AltCorrelationEngine.compare(usA, usB, usCorpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        CorrelationResult jpPair = AltCorrelationEngine.compare(jpA, jpB, usCorpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(usPair.pros().stream().noneMatch(e -> e.code().equals("TIMEZONE_RARE_MATCH")),
                "Dominant US-East timezone must score 0 on a US-East server");
        assertTrue(jpPair.pros().stream().anyMatch(e -> e.code().equals("TIMEZONE_RARE_MATCH")),
                "Rare Tokyo timezone must earn adaptive IDF bonus on a US-East server");

        // 2. CIS server corpus: UTC+3 is dominant (scores 0), UTC-5 is rare (scores TIMEZONE_RARE_MATCH)
        List<ProfileView> cisCorpusList = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            cisCorpusList.add(new ProfileBuilder(UUID.randomUUID(), "CisPlayer" + i)
                    .ip("198.51." + (40 + i) + ".1", BASE_TS, BASE_TS + 1000, 3)
                    .activeHours(hoursMoscow)
                    .build());
        }
        ProfileView ruA = new ProfileBuilder(UUID.randomUUID(), "DomRuA")
                .ip("198.51.210.1", BASE_TS, BASE_TS + 1000, 3).activeHours(hoursMoscow).build();
        ProfileView ruB = new ProfileBuilder(UUID.randomUUID(), "DomRuB")
                .ip("198.51.210.2", BASE_TS, BASE_TS + 1000, 3).activeHours(hoursMoscow).build();
        cisCorpusList.addAll(List.of(ruA, ruB, usA, usB));

        CorpusStats cisCorpus = CorpusStats.build(cisCorpusList, Map.of());
        assertTrue(cisCorpus.isDominantTimezone(estMsk.utcOffsetHours()));
        assertFalse(cisCorpus.isDominantTimezone(estUs.utcOffsetHours()));

        CorrelationResult ruPairOnCis = AltCorrelationEngine.compare(ruA, ruB, cisCorpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        CorrelationResult usPairOnCis = AltCorrelationEngine.compare(usA, usB, cisCorpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(ruPairOnCis.pros().stream().noneMatch(e -> e.code().equals("TIMEZONE_RARE_MATCH")),
                "Dominant UTC+3 timezone must score 0 on a CIS server");
        assertTrue(usPairOnCis.pros().stream().anyMatch(e -> e.code().equals("TIMEZONE_RARE_MATCH")),
                "Rare UTC-5 timezone must earn adaptive IDF bonus on a CIS server");

        // 3. Divergent timezones (UTC-5 vs UTC+3, diff = 8h >= 5h) apply TIMEZONE_DIFF (-5)
        CorrelationResult tzConflict = AltCorrelationEngine.compare(usA, ruA, cisCorpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(tzConflict.contras().stream().anyMatch(e -> e.code().equals("TIMEZONE_DIFF") && e.points() == -5),
                "Expected TIMEZONE_DIFF (-5) between UTC-5 and UTC+3, contras: " + tzConflict.contras());
    }

    @Test
    void residentialProxyDampingAndV110HandshakeRttPackApplyAndRdnsGeoSignals() {
        // 1. RESIDENTIAL_PROXY shared IP damping: <= 10 base (no <24h boost), decays to 4 with 16 accounts
        assertEquals(10, sharedIpOnlyScore("198.51.100.80", NetClass.RESIDENTIAL_PROXY, 2, BASE_TS, BASE_TS + 60_000L));
        assertEquals(4, sharedIpOnlyScore("198.51.100.81", NetClass.RESIDENTIAL_PROXY, 16, BASE_TS, BASE_TS + 60_000L));

        // RESIDENTIAL_PROXY disables residential geo contradiction
        String ipResProxy = "198.51.100.82";
        String ipCleanDe = "203.0.113.82";
        Map<String, IpIntelRecord> proxyGeoMap = Map.of(
                ipResProxy, intel(ipResProxy, "US", "Miami", "AS7922", "Comcast", NetClass.RESIDENTIAL_PROXY),
                ipCleanDe, intel(ipCleanDe, "DE", "Berlin", "AS3320", "Deutsche Telekom", NetClass.RESIDENTIAL_DYNAMIC)
        );
        ProfileView rpA = new ProfileBuilder(UUID.randomUUID(), "ResProxyUser").ip(ipResProxy, BASE_TS, BASE_TS, 1).build();
        ProfileView rpB = new ProfileBuilder(UUID.randomUUID(), "CleanDeUser").ip(ipCleanDe, BASE_TS, BASE_TS, 1).build();
        CorpusStats rpCorpus = CorpusStats.build(List.of(rpA, rpB), proxyGeoMap);
        CorrelationResult rpRes = AltCorrelationEngine.compare(rpA, rpB, rpCorpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(rpRes.contras().stream().noneMatch(e -> e.code().startsWith("GEO_")),
                "Geo contradiction must be disabled when either side uses RESIDENTIAL_PROXY");

        // 2. Handshake sequence IDF, RTT similarity/divergence, packApplyMs similarity/divergence, and rDNS effectiveCity
        String ipEkb1 = "95.165.44.10";
        String ipEkb2 = "95.165.99.20"; // Different /20, same ISP, noisy GeoIP says Moscow/Kazan but rDNS proves both are Yekaterinburg!
        IpIntelRecord ekbIntel1 = new IpIntelRecord(
                ipEkb1, "RU", "Moscow", "", "Yekaterinburg",
                "AS12389", "PJSC Rostelecom", "95-165-44-10-ekb01.broadband.rostelecom.ru",
                NetClass.RESIDENTIAL_DYNAMIC, false, false, false,
                56.8389, 60.6057, "Asia/Yekaterinburg", 18000, 0, "", BASE_TS
        );
        IpIntelRecord ekbIntel2 = new IpIntelRecord(
                ipEkb2, "RU", "Kazan", "", "Yekaterinburg",
                "AS12389", "PJSC Rostelecom", "95-165-99-20-ekb04.broadband.rostelecom.ru",
                NetClass.RESIDENTIAL_DYNAMIC, false, false, false,
                56.8389, 60.6057, "Asia/Yekaterinburg", 18000, 0, "", BASE_TS
        );

        List<ProfileView> v110CorpusList = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            v110CorpusList.add(new ProfileBuilder(UUID.randomUUID(), "Stock" + i)
                    .proto(767)
                    .handshake("CI>BR>KP>CE", "stock001", "")
                    .build());
        }
        ProfileView hA = new ProfileBuilder(UUID.randomUUID(), "RareClientA")
                .ip(ipEkb1, BASE_TS, BASE_TS + 1000, 3)
                .proto(767)
                .mods(Set.of("litematica", "tweakeroo", "minihud"))
                .handshake("BR>CI>RG>KP>CE", "a1b2c3d4", "")
                .rtt(38, 41, 2, 10)
                .packApplyMs(420L)
                .build();
        ProfileView hB = new ProfileBuilder(UUID.randomUUID(), "RareClientB")
                .ip(ipEkb2, BASE_TS, BASE_TS + 1000, 3)
                .proto(767)
                .mods(Set.of("litematica", "tweakeroo", "minihud"))
                .handshake("BR>CI>RG>KP>CE", "a1b2c3d4", "")
                .rtt(40, 42, 3, 10)
                .packApplyMs(445L)
                .build();
        ProfileView hDiv = new ProfileBuilder(UUID.randomUUID(), "DivergentC")
                .ip(ipCleanDe, BASE_TS, BASE_TS + 1000, 3)
                .proto(767)
                .handshake("CI>BR>KP>CE", "stock001", "")
                .rtt(125, 130, 4, 10)
                .packApplyMs(2500L)
                .build();
        v110CorpusList.addAll(List.of(hA, hB, hDiv));

        Map<String, IpIntelRecord> v110IntelMap = Map.of(
                ipEkb1, ekbIntel1,
                ipEkb2, ekbIntel2,
                ipCleanDe, intel(ipCleanDe, "DE", "Berlin", "AS3320", "Deutsche Telekom", NetClass.RESIDENTIAL_DYNAMIC)
        );
        CorpusStats v110Corpus = CorpusStats.build(v110CorpusList, v110IntelMap);

        CorrelationResult matched = AltCorrelationEngine.compare(hA, hB, v110Corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(matched.pros().stream().anyMatch(e -> e.code().equals("GEO_SAME_CITY_ISP")),
                "rDNS effectiveCity must resolve both to Yekaterinburg + AS12389, pros=" + matched.pros());
        assertTrue(matched.pros().stream().anyMatch(e -> e.code().equals("HANDSHAKE_SEQ_MATCH")),
                "Rare handshake sequence must award HANDSHAKE_SEQ_MATCH, pros=" + matched.pros());
        assertTrue(matched.pros().stream().anyMatch(e -> e.code().equals("RTT_SIMILAR") && e.points() == 3),
                "Similar baseline RTT must award RTT_SIMILAR (+3), pros=" + matched.pros());
        assertTrue(matched.pros().stream().anyMatch(e -> e.code().equals("PACK_APPLY_SIMILAR") && e.points() == 3),
                "Similar packApplyMs must award PACK_APPLY_SIMILAR (+3), pros=" + matched.pros());

        CorrelationResult divergent = AltCorrelationEngine.compare(hA, hDiv, v110Corpus, PairTemporalStats.EMPTY, StaffRelation.NONE);
        assertTrue(divergent.contras().stream().anyMatch(e -> e.code().equals("HANDSHAKE_SEQ_DIFF") && e.points() == -3));
        assertTrue(divergent.contras().stream().anyMatch(e -> e.code().equals("RTT_DIVERGENT") && e.points() == -4));
        assertTrue(divergent.contras().stream().anyMatch(e -> e.code().equals("PACK_APPLY_DIFF") && e.points() == -3));
    }
}
