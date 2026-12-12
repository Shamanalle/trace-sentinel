package com.kasper.tracesentinel.common.ip;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Locale;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Network class, subnet (IPv4 /24, /20 and IPv6 /64), global reverse-DNS branch-city parser,
 * physical Geo-RTT consistency verifier, and resilient IP intelligence classifier with
 * quota-governed residential proxy detection ({@code proxycheck.io v2}).
 *
 * <p>Key guarantees:
 * <ul>
 *   <li>Never caches failed or empty lookups for 24h (returns {@code null} on failure/rate limit).</li>
 *   <li>Token-bucket rate limiter (30 req/min, burst 10) protects external APIs during bot raids.</li>
 *   <li>Primary {@code ip-api.com} lookup (with lat/lon/timezone/offset) + {@code ipinfo.io} fallback.</li>
 *   <li>Daily-budgeted {@code proxycheck.io v2} residential proxy check that never misclassifies clean
 *       {@code proxy="no"} {@code "Residential"}/{@code "Business"}/{@code "Wireless"} records.</li>
 *   <li>Deterministic offline ASN + rDNS classifier powered by {@link AsnRules} and {@link RdnsCityRules}.</li>
 * </ul>
 */
public final class IpIntelClassifier {

    public static final String USER_AGENT = "TraceSentinel/1.1.0";
    public static final double DEFAULT_MAX_TOKENS = 10.0;
    public static final double DEFAULT_REFILL_PER_SECOND = 0.5; // 30 req/min
    public static final int DEFAULT_PROXYCHECK_DAILY_FREE = 85;
    public static final int DEFAULT_PROXYCHECK_DAILY_KEYED = 900;

    /** Sentinel value indicating an unknown UTC offset ({@code 0} is valid UTC+0). */
    public static final int UNKNOWN_UTC_OFFSET = 99999;

    public enum NetClass {
        RESIDENTIAL_DEDICATED("net-class.residential-dedicated", "Residential ISP", "Домашний ISP"),
        RESIDENTIAL_DYNAMIC("net-class.residential-dynamic", "Dynamic Residential ISP", "Динамический ISP"),
        MOBILE_CGNAT("net-class.mobile-cgnat", "Mobile / CGNAT", "Мобильная сеть / CGNAT"),
        RESIDENTIAL_PROXY("net-class.residential-proxy", "Residential Proxy", "Резидентный прокси"),
        VPN_HOSTING("net-class.vpn-hosting", "VPN / Hosting", "VPN / Хостинг"),
        UNKNOWN("net-class.unknown", "Unknown", "Не определено");

        private final String i18nKey;
        private final String displayEn;
        private final String displayRu;

        NetClass(String i18nKey, String displayEn, String displayRu) {
            this.i18nKey = i18nKey;
            this.displayEn = displayEn;
            this.displayRu = displayRu;
        }

        public String i18nKey() {
            return i18nKey;
        }

        public String displayEn() {
            return displayEn;
        }

        public String displayRu() {
            return displayRu;
        }

        public boolean isSharedPool() {
            return this == MOBILE_CGNAT || this == VPN_HOSTING || this == RESIDENTIAL_PROXY;
        }

        public boolean isCleanResidential() {
            return this == RESIDENTIAL_DEDICATED || this == RESIDENTIAL_DYNAMIC;
        }

        public static NetClass parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return UNKNOWN;
            }
            try {
                return NetClass.valueOf(raw.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ex) {
                return UNKNOWN;
            }
        }
    }

    public enum GeoRttStatus {
        UNKNOWN("geo-rtt.unknown", "no data", "нет данных"),
        CONSISTENT("geo-rtt.consistent", "consistent with geo", "соответствует гео"),
        IMPOSSIBLE_FAST("geo-rtt.impossible-fast", "faster than fiber limit (proxy/geo drift)", "ниже физ. предела (прокси/гео-люфт)"),
        HIGH_OVERHEAD("geo-rtt.high-overhead", "above direct-route norm (likely VPN/tunnel)", "выше нормы для гео (вероятный VPN/туннель)");

        private final String i18nKey;
        private final String labelEn;
        private final String labelRu;

        GeoRttStatus(String i18nKey, String labelEn, String labelRu) {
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

        public boolean isMismatch() {
            return this == IMPOSSIBLE_FAST || this == HIGH_OVERHEAD;
        }
    }

    public record GeoRttVerdict(
            GeoRttStatus status,
            int distanceKm,
            int expectedMinMs,
            int expectedMaxDirectMs,
            String detail
    ) {
        public static final GeoRttVerdict UNKNOWN = new GeoRttVerdict(GeoRttStatus.UNKNOWN, -1, -1, -1, "");
    }

    public record ServerCoords(
            double lat,
            double lon,
            String country,
            String city
    ) {
        public boolean isValid() {
            return hasValidCoords(lat, lon);
        }
    }

    public record ProxyCheckOutcome(
            boolean ok,
            boolean isProxy,
            int riskScore,
            String proxyType,
            String country,
            String region,
            String city,
            String timezone,
            double lat,
            double lon,
            String asn,
            String org
    ) {
        public static final ProxyCheckOutcome EMPTY = new ProxyCheckOutcome(
                false, false, -1, "", "", "", "", "", 0.0, 0.0, "", ""
        );
    }

    public record IpIntelRecord(
            String ip,
            String country,
            String city,
            String region,
            String rdnsCity,
            String asn,
            String org,
            String rdns,
            NetClass netClass,
            boolean proxy,
            boolean hosting,
            boolean mobile,
            double lat,
            double lon,
            String timezone,
            int utcOffsetSec,
            int riskScore,
            String proxyType,
            long fetchedAt
    ) {
        public IpIntelRecord {
            ip = ip == null ? "" : ip;
            country = country == null ? "" : country;
            city = city == null ? "" : city;
            region = region == null ? "" : region;
            rdnsCity = rdnsCity == null ? "" : rdnsCity;
            asn = asn == null ? "" : asn;
            org = org == null ? "" : org;
            rdns = rdns == null ? "" : rdns;
            netClass = netClass == null ? NetClass.UNKNOWN : netClass;
            timezone = timezone == null ? "" : timezone;
            proxyType = proxyType == null ? "" : proxyType;
        }

        /** Backward-compatible v1.0.0 11-argument constructor (auto-infers rDNS city). */
        public IpIntelRecord(
                String ip,
                String country,
                String city,
                String asn,
                String org,
                String rdns,
                NetClass netClass,
                boolean proxy,
                boolean hosting,
                boolean mobile,
                long fetchedAt
        ) {
            this(
                    ip, country, city, "", inferCityFromRdns(rdns),
                    asn, org, rdns, netClass, proxy, hosting, mobile,
                    0.0, 0.0, "", UNKNOWN_UTC_OFFSET, -1, "", fetchedAt
            );
        }

        public boolean isSuspicious() {
            return netClass == NetClass.VPN_HOSTING
                    || netClass == NetClass.RESIDENTIAL_PROXY
                    || proxy
                    || hosting
                    || riskScore >= 66;
        }

        public boolean hasGeoCoords() {
            return hasValidCoords(lat, lon);
        }

        public boolean hasUtcOffset() {
            return utcOffsetSec != UNKNOWN_UTC_OFFSET && Math.abs(utcOffsetSec) <= 50400;
        }

        public int utcOffsetHours() {
            return hasUtcOffset() ? (int) Math.round(utcOffsetSec / 3600.0) : UNKNOWN_UTC_OFFSET;
        }

        /** Prefers the ISP branch city inferred from rDNS over noisy GeoIP city on clean residential IPs. */
        public String effectiveCity() {
            if (!rdnsCity.isEmpty() && !isSuspicious()) {
                return rdnsCity;
            }
            return city;
        }

        public String formatLocationRich() {
            String eff = effectiveCity();
            String base = formatLocation(country, eff);
            if (!rdnsCity.isEmpty() && !isSuspicious()) {
                if (!city.isEmpty() && !sameCityLoose(rdnsCity, city)) {
                    return base + " (rDNS; Geo: " + city + ")";
                }
                return base + " (rDNS)";
            }
            return base;
        }
    }

    private final AsnRules rules;
    private final RdnsCityRules rdnsCityRules;
    private final LongSupplier nanoTimeSource;
    private final LongSupplier epochDaySource;

    private final Object rateLock = new Object();
    private final double maxTokens;
    private final double refillPerSecond;
    private double tokens;
    private long lastRefillNanos;

    private final Object proxyCheckBudgetLock = new Object();
    private long proxyCheckBudgetDay = Long.MIN_VALUE;
    private int proxyCheckUsedToday = 0;

    private volatile boolean proxyCheckEnabled = true;
    private volatile String proxyCheckApiKey = "";
    private volatile int proxyCheckDailyLimitFree = DEFAULT_PROXYCHECK_DAILY_FREE;
    private volatile int proxyCheckDailyLimitKeyed = DEFAULT_PROXYCHECK_DAILY_KEYED;
    private volatile double serverLat = Double.NaN;
    private volatile double serverLon = Double.NaN;

    private final HttpClient httpClient;

    public IpIntelClassifier() {
        this(AsnRules.defaultRules(), RdnsCityRules.defaultRules(),
                System::nanoTime, () -> LocalDate.now(ZoneOffset.UTC).toEpochDay(),
                DEFAULT_MAX_TOKENS, DEFAULT_REFILL_PER_SECOND);
    }

    public IpIntelClassifier(AsnRules rules) {
        this(rules, RdnsCityRules.defaultRules(),
                System::nanoTime, () -> LocalDate.now(ZoneOffset.UTC).toEpochDay(),
                DEFAULT_MAX_TOKENS, DEFAULT_REFILL_PER_SECOND);
    }

    public IpIntelClassifier(LongSupplier nanoTimeSource) {
        this(AsnRules.defaultRules(), RdnsCityRules.defaultRules(),
                nanoTimeSource, () -> LocalDate.now(ZoneOffset.UTC).toEpochDay(),
                DEFAULT_MAX_TOKENS, DEFAULT_REFILL_PER_SECOND);
    }

    public IpIntelClassifier(AsnRules rules, LongSupplier nanoTimeSource) {
        this(rules, RdnsCityRules.defaultRules(),
                nanoTimeSource, () -> LocalDate.now(ZoneOffset.UTC).toEpochDay(),
                DEFAULT_MAX_TOKENS, DEFAULT_REFILL_PER_SECOND);
    }

    public IpIntelClassifier(
            AsnRules rules,
            LongSupplier nanoTimeSource,
            double maxTokens,
            double refillPerSecond
    ) {
        this(rules, RdnsCityRules.defaultRules(),
                nanoTimeSource, () -> LocalDate.now(ZoneOffset.UTC).toEpochDay(),
                maxTokens, refillPerSecond);
    }

    public IpIntelClassifier(
            AsnRules rules,
            RdnsCityRules rdnsCityRules,
            LongSupplier nanoTimeSource,
            LongSupplier epochDaySource,
            double maxTokens,
            double refillPerSecond
    ) {
        this.rules = rules != null ? rules : AsnRules.defaultRules();
        this.rdnsCityRules = rdnsCityRules != null ? rdnsCityRules : RdnsCityRules.defaultRules();
        this.nanoTimeSource = Objects.requireNonNull(nanoTimeSource, "nanoTimeSource");
        this.epochDaySource = Objects.requireNonNull(epochDaySource, "epochDaySource");
        this.maxTokens = Math.max(1.0, maxTokens);
        this.refillPerSecond = Math.max(0.01, refillPerSecond);
        this.tokens = this.maxTokens;
        this.lastRefillNanos = this.nanoTimeSource.getAsLong();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .build();
    }

    public AsnRules getRules() {
        return rules;
    }

    public RdnsCityRules getRdnsCityRules() {
        return rdnsCityRules;
    }

    public void configureProxyCheck(boolean enabled, String apiKey, int dailyLimitFree, int dailyLimitKeyed) {
        this.proxyCheckEnabled = enabled;
        this.proxyCheckApiKey = apiKey == null ? "" : apiKey.trim();
        this.proxyCheckDailyLimitFree = Math.max(0, dailyLimitFree);
        this.proxyCheckDailyLimitKeyed = Math.max(0, dailyLimitKeyed);
    }

    public void setServerCoords(double lat, double lon) {
        if (hasValidCoords(lat, lon)) {
            this.serverLat = lat;
            this.serverLon = lon;
        }
    }

    public void clearServerCoords() {
        this.serverLat = Double.NaN;
        this.serverLon = Double.NaN;
    }

    public boolean hasServerCoords() {
        return hasValidCoords(serverLat, serverLon);
    }

    public double getServerLat() {
        return serverLat;
    }

    public double getServerLon() {
        return serverLon;
    }

    public static boolean hasValidCoords(double lat, double lon) {
        return !Double.isNaN(lat) && !Double.isNaN(lon)
                && !Double.isInfinite(lat) && !Double.isInfinite(lon)
                && Math.abs(lat) <= 90.0 && Math.abs(lon) <= 180.0
                && (Math.abs(lat) > 0.001 || Math.abs(lon) > 0.001);
    }

    public static String normalizeIp(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String s = raw.trim();
        if (s.startsWith("/")) {
            s = s.substring(1);
        }
        int pct = s.indexOf('%');
        if (pct > 0) {
            s = s.substring(0, pct);
        }
        if (s.regionMatches(true, 0, "::ffff:", 0, 7)) {
            s = s.substring(7);
        }
        return s.toLowerCase(Locale.ROOT);
    }

    public static boolean isPublicRoutableIp(String rawIp) {
        String ip = normalizeIp(rawIp);
        if (ip.isEmpty()) {
            return false;
        }
        try {
            InetAddress addr = InetAddress.getByName(ip);
            if (addr.isAnyLocalAddress()
                    || addr.isLoopbackAddress()
                    || addr.isSiteLocalAddress()
                    || addr.isLinkLocalAddress()
                    || addr.isMulticastAddress()) {
                return false;
            }
            if (addr instanceof Inet4Address v4) {
                byte[] b = v4.getAddress();
                int b0 = b[0] & 0xFF;
                int b1 = b[1] & 0xFF;
                // 0.0.0.0/8, 100.64.0.0/10 (RFC6598 CGNAT)
                if (b0 == 0) {
                    return false;
                }
                if (b0 == 100 && b1 >= 64 && b1 <= 127) {
                    return false;
                }
            }
            return true;
        } catch (Throwable ex) {
            return false;
        }
    }

    public static boolean isRfc6598Cgnat(String rawIp) {
        String ip = normalizeIp(rawIp);
        if (ip.isEmpty()) {
            return false;
        }
        try {
            InetAddress addr = InetAddress.getByName(ip);
            if (addr instanceof Inet4Address v4) {
                byte[] b = v4.getAddress();
                return (b[0] & 0xFF) == 100 && (b[1] & 0xFF) >= 64 && (b[1] & 0xFF) <= 127;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    /** IPv4 /24 prefix in {@code "a.b.c."} format for subnet watchlist &amp; correlation rules. */
    public static String subnet24(String rawIp) {
        String ip = normalizeIp(rawIp);
        String[] parts = ip.split("\\.");
        if (parts.length == 4) {
            return parts[0] + "." + parts[1] + "." + parts[2] + ".";
        }
        return "";
    }

    /** IPv4 /20 block for correlating adjacent residential PPPoE pools within the same city/ISP. */
    public static String subnet20(String rawIp) {
        String ip = normalizeIp(rawIp);
        String[] parts = ip.split("\\.");
        if (parts.length == 4) {
            try {
                int third = Integer.parseInt(parts[2]) & 0xF0;
                return parts[0] + "." + parts[1] + "." + third + ".0/20";
            } catch (NumberFormatException ignored) {
            }
        }
        return "";
    }

    /** IPv6 /64 subscriber prefix. */
    public static String subnet64(String rawIp) {
        String ip = normalizeIp(rawIp);
        if (!ip.contains(":")) {
            return "";
        }
        try {
            InetAddress addr = InetAddress.getByName(ip);
            if (addr instanceof Inet6Address v6) {
                byte[] b = v6.getAddress();
                return String.format(Locale.ROOT, "%02x%02x:%02x%02x:%02x%02x:%02x%02x::/64",
                        b[0] & 0xFF, b[1] & 0xFF, b[2] & 0xFF, b[3] & 0xFF,
                        b[4] & 0xFF, b[5] & 0xFF, b[6] & 0xFF, b[7] & 0xFF);
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    /** Infers an ISP branch city from rDNS using bundled global rules. */
    public static String inferCityFromRdns(String rdns) {
        return inferCityFromRdns(RdnsCityRules.defaultRules(), AsnRules.defaultRules(), rdns);
    }

    /** Infers an ISP branch city from rDNS using explicit rulesets. */
    public static String inferCityFromRdns(RdnsCityRules rdnsRules, AsnRules asnRules, String rdns) {
        RdnsCityRules active = rdnsRules != null ? rdnsRules : RdnsCityRules.defaultRules();
        return active.inferCity(rdns, asnRules);
    }

    /** Instance helper using this classifier's configured rDNS and ASN rules. */
    public String inferCity(String rdns) {
        return this.rdnsCityRules.inferCity(rdns, this.rules);
    }

    /** Loose city name matching across transliterations and regional suffixes. */
    public static boolean sameCityLoose(String a, String b) {
        return RdnsCityRules.defaultRules().sameCityLoose(a, b);
    }

    /** Computes great-circle distance in kilometers (Haversine formula). */
    public static double haversineKm(double lat1, double lon1, double lat2, double lon2) {
        double r = 6371.0;
        double dLat = Math.toRadians(lat2 - lat1);
        double dLon = Math.toRadians(lon2 - lon1);
        double a = Math.sin(dLat / 2.0) * Math.sin(dLat / 2.0)
                + Math.cos(Math.toRadians(lat1)) * Math.cos(Math.toRadians(lat2))
                * Math.sin(dLon / 2.0) * Math.sin(dLon / 2.0);
        return 2.0 * r * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0.0, 1.0 - a)));
    }

    /** Evaluates Geo-RTT consistency against this classifier's configured server coordinates. */
    public GeoRttVerdict evaluateGeoRtt(
            IpIntelRecord intel,
            int minRttMs,
            int medRttMs,
            int jitterMs,
            int samples
    ) {
        return evaluateGeoRtt(intel, minRttMs, medRttMs, jitterMs, samples, this.serverLat, this.serverLon);
    }

    /**
     * Physical verification of GeoIP coordinates against measured baseline RTT.
     *
     * <p>Detects both proxy/geo-drift anomalies (RTT faster than fiber speed of light) and
     * hidden VPN tunnels (stable high baseline RTT far above direct-route expectation).
     * High jitter ({@code jitterMs > 35}) is treated as unstable Wi-Fi/cellular lag and never
     * triggers {@link GeoRttStatus#HIGH_OVERHEAD}.
     */
    public static GeoRttVerdict evaluateGeoRtt(
            IpIntelRecord intel,
            int minRttMs,
            int medRttMs,
            int jitterMs,
            int samples,
            double serverLat,
            double serverLon
    ) {
        if (intel == null || !intel.hasGeoCoords() || !hasValidCoords(serverLat, serverLon)
                || minRttMs <= 0 || samples < 4) {
            return GeoRttVerdict.UNKNOWN;
        }
        int distKm = (int) Math.round(haversineKm(serverLat, serverLon, intel.lat(), intel.lon()));
        // Light in optical fiber ~200 km/ms -> RTT_min >= 2*dist/200 = dist/100; with GeoIP margin: dist/145
        int expectedMinMs = Math.max(1, (int) Math.floor(distKm / 145.0));
        // Upper bound for direct terrestrial routing without VPN/tunnel detours
        int expectedMaxDirectMs = (int) Math.round(55.0 + distKm / 35.0);

        if (distKm >= 1500 && minRttMs < Math.max(8, expectedMinMs)) {
            return new GeoRttVerdict(
                    GeoRttStatus.IMPOSSIBLE_FAST,
                    distKm,
                    expectedMinMs,
                    expectedMaxDirectMs,
                    "min " + minRttMs + " ms at " + distKm + " km (physical floor >=" + expectedMinMs + " ms)"
            );
        }

        // Stable high baseline latency (jitter <= 35 ms rules out Wi-Fi/cellular spikes)
        int overheadThreshold = Math.max(95, expectedMaxDirectMs + 45);
        if (samples >= 5 && jitterMs >= 0 && jitterMs <= 35 && minRttMs >= overheadThreshold) {
            return new GeoRttVerdict(
                    GeoRttStatus.HIGH_OVERHEAD,
                    distKm,
                    expectedMinMs,
                    expectedMaxDirectMs,
                    "min " + minRttMs + " ms at " + distKm + " km (direct norm <=" + expectedMaxDirectMs + " ms)"
            );
        }

        return new GeoRttVerdict(
                GeoRttStatus.CONSISTENT,
                distKm,
                expectedMinMs,
                expectedMaxDirectMs,
                distKm + " km · norm " + expectedMinMs + "-" + expectedMaxDirectMs + " ms"
        );
    }

    /**
     * Classifies a network offline and deterministically using the default bundled {@link AsnRules}.
     */
    public static NetClass classify(
            String ip,
            String asn,
            String org,
            String rdns,
            boolean apiProxy,
            boolean apiHosting,
            boolean apiMobile
    ) {
        return classify(AsnRules.defaultRules(), ip, asn, org, rdns, apiProxy, apiHosting, apiMobile, -1, "");
    }

    public static NetClass classify(
            String ip,
            String asn,
            String org,
            String rdns,
            boolean apiProxy,
            boolean apiHosting,
            boolean apiMobile,
            int riskScore,
            String proxyType
    ) {
        return classify(AsnRules.defaultRules(), ip, asn, org, rdns, apiProxy, apiHosting, apiMobile, riskScore, proxyType);
    }

    /**
     * Classifies a network offline and deterministically using this classifier's configured {@link AsnRules}.
     */
    public NetClass classifyWithRules(
            String ip,
            String asn,
            String org,
            String rdns,
            boolean apiProxy,
            boolean apiHosting,
            boolean apiMobile
    ) {
        return classify(this.rules, ip, asn, org, rdns, apiProxy, apiHosting, apiMobile, -1, "");
    }

    public NetClass classifyWithRules(
            String ip,
            String asn,
            String org,
            String rdns,
            boolean apiProxy,
            boolean apiHosting,
            boolean apiMobile,
            int riskScore,
            String proxyType
    ) {
        return classify(this.rules, ip, asn, org, rdns, apiProxy, apiHosting, apiMobile, riskScore, proxyType);
    }

    public static NetClass classify(
            AsnRules rules,
            String ip,
            String asn,
            String org,
            String rdns,
            boolean apiProxy,
            boolean apiHosting,
            boolean apiMobile
    ) {
        return classify(rules, ip, asn, org, rdns, apiProxy, apiHosting, apiMobile, -1, "");
    }

    /**
     * Classifies a network offline and deterministically using explicit {@link AsnRules},
     * API flags, and optional {@code proxycheck.io v2} risk/type fields.
     */
    public static NetClass classify(
            AsnRules rules,
            String ip,
            String asn,
            String org,
            String rdns,
            boolean apiProxy,
            boolean apiHosting,
            boolean apiMobile,
            int riskScore,
            String proxyType
    ) {
        AsnRules activeRules = rules != null ? rules : AsnRules.defaultRules();
        String normAsn = AsnRules.normalizeAsn(asn);
        String normOrg = org == null ? "" : org.trim();
        String normRdns = rdns == null ? "" : rdns.trim();
        String normPType = proxyType == null ? "" : proxyType.trim().toLowerCase(Locale.ROOT);

        boolean explicitHostingOrVpn = apiHosting
                || looksLikeHostingOrVpn(activeRules, normAsn, normOrg, normRdns)
                || normPType.contains("vpn")
                || normPType.contains("tor")
                || normPType.contains("hosting");
        if (explicitHostingOrVpn) {
            return NetClass.VPN_HOSTING;
        }

        // Residential proxy / compromised router: non-datacenter ISP flagged as proxy or high-risk.
        // Note: generic proxycheck.io labels ("Residential", "Business", "Wireless") are never matched here.
        boolean explicitProxyProtocol = normPType.contains("compromised")
                || normPType.contains("socks")
                || normPType.contains("proxy")
                || normPType.contains("http")
                || normPType.contains("scraper");
        if (apiProxy || riskScore >= 66 || explicitProxyProtocol) {
            return NetClass.RESIDENTIAL_PROXY;
        }

        if (isRfc6598Cgnat(ip)) {
            return NetClass.MOBILE_CGNAT;
        }

        boolean rdnsBroadband = !normRdns.isEmpty() && activeRules.rdnsBroadbandPattern().matcher(normRdns).find();
        boolean rdnsMobile = !normRdns.isEmpty() && activeRules.rdnsMobilePattern().matcher(normRdns).find();
        boolean orgMobile = !normOrg.isEmpty() && activeRules.orgMobilePattern().matcher(normOrg).find();

        if (rdnsMobile) {
            return NetClass.MOBILE_CGNAT;
        }
        if (activeRules.mobileCgnatAsns().contains(normAsn) && !rdnsBroadband) {
            return NetClass.MOBILE_CGNAT;
        }
        if (apiMobile && !rdnsBroadband) {
            return NetClass.MOBILE_CGNAT;
        }
        if (orgMobile && !rdnsBroadband && !activeRules.dynamicResidentialAsns().contains(normAsn)) {
            return NetClass.MOBILE_CGNAT;
        }

        if (activeRules.dynamicResidentialAsns().contains(normAsn) || rdnsBroadband) {
            return NetClass.RESIDENTIAL_DYNAMIC;
        }

        if (!normAsn.isEmpty() || !normOrg.isEmpty()) {
            return NetClass.RESIDENTIAL_DEDICATED;
        }
        return NetClass.UNKNOWN;
    }

    public static boolean looksLikeHostingOrVpn(String asn, String org, String rdns) {
        return looksLikeHostingOrVpn(AsnRules.defaultRules(), asn, org, rdns);
    }

    public boolean isHostingOrVpn(String asn, String org, String rdns) {
        return looksLikeHostingOrVpn(this.rules, asn, org, rdns);
    }

    public static boolean looksLikeHostingOrVpn(AsnRules rules, String asn, String org, String rdns) {
        AsnRules activeRules = rules != null ? rules : AsnRules.defaultRules();
        String normAsn = AsnRules.normalizeAsn(asn);
        if (!normAsn.isEmpty() && activeRules.hostingVpnAsns().contains(normAsn)) {
            return true;
        }
        String hay = ((org == null ? "" : org) + " " + (rdns == null ? "" : rdns)).toLowerCase(Locale.ROOT);
        if (hay.isBlank()) {
            return false;
        }
        for (String kw : activeRules.hostingKeywords()) {
            if (hay.contains(kw)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Parses a {@code proxycheck.io/v2/<ip>} JSON body safely.
     *
     * <p>CRITICAL: When {@code proxycheck.io} returns {@code proxy: "no"} and {@code risk < 50},
     * its generic {@code type} field ({@code "Residential"}, {@code "Business"}, {@code "Wireless"})
     * is intentionally discarded (empty {@code proxyType}) so clean home IPs are never flagged.
     */
    public static ProxyCheckOutcome parseProxyCheckResponse(String ip, String jsonBody) {
        if (ip == null || ip.isBlank() || jsonBody == null || jsonBody.isBlank()) {
            return ProxyCheckOutcome.EMPTY;
        }
        try {
            JsonObject rootObj = JsonParser.parseString(jsonBody).getAsJsonObject();
            String st = jsonString(rootObj, "status");
            if ((!"ok".equalsIgnoreCase(st) && !"warning".equalsIgnoreCase(st))
                    || !rootObj.has(ip)
                    || !rootObj.get(ip).isJsonObject()) {
                return ProxyCheckOutcome.EMPTY;
            }
            JsonObject rec = rootObj.getAsJsonObject(ip);
            String pcProxy = jsonString(rec, "proxy");
            String pcType = jsonString(rec, "type");
            int pcRisk = jsonInt(rec, "risk", -1);
            boolean pcIsProxy = "yes".equalsIgnoreCase(pcProxy);
            // Discard generic network type ("Residential"/"Business"/"Wireless") on clean non-proxy IPs
            String safeProxyType = (!pcType.isEmpty() && (pcIsProxy || pcRisk >= 50)) ? pcType : "";

            String country = jsonString(rec, "isocode").toUpperCase(Locale.ROOT);
            String region = jsonString(rec, "region");
            String city = jsonString(rec, "city");
            String timezone = jsonString(rec, "timezone");
            double lat = jsonDouble(rec, "latitude", 0.0);
            double lon = jsonDouble(rec, "longitude", 0.0);
            String asn = AsnRules.normalizeAsn(jsonString(rec, "asn"));
            String org = jsonString(rec, "organisation");
            if (org.isEmpty()) {
                org = jsonString(rec, "provider");
            }
            return new ProxyCheckOutcome(
                    true, pcIsProxy, pcRisk, safeProxyType,
                    country, region, city, timezone, lat, lon, asn, org
            );
        } catch (Throwable ignored) {
            return ProxyCheckOutcome.EMPTY;
        }
    }

    /**
     * One-shot asynchronous-safe lookup of the server host's own approximate geographic coordinates
     * via {@code ip-api.com} for automatic Geo-RTT calibration. Returns {@code null} on failure.
     */
    public ServerCoords fetchSelfServerCoordsSync() {
        try {
            HttpRequest req = HttpRequest.newBuilder(
                            URI.create("http://ip-api.com/json/?fields=status,countryCode,city,lat,lon"))
                    .timeout(Duration.ofSeconds(3))
                    .header("User-Agent", USER_AGENT)
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() == 200 && resp.body() != null && !resp.body().isBlank()) {
                JsonObject obj = JsonParser.parseString(resp.body()).getAsJsonObject();
                if ("success".equalsIgnoreCase(jsonString(obj, "status"))) {
                    double lat = jsonDouble(obj, "lat", Double.NaN);
                    double lon = jsonDouble(obj, "lon", Double.NaN);
                    String cc = jsonString(obj, "countryCode").toUpperCase(Locale.ROOT);
                    String city = jsonString(obj, "city");
                    ServerCoords coords = new ServerCoords(lat, lon, cc, city);
                    if (coords.isValid()) {
                        return coords;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    public IpIntelRecord fetchSync(String rawIp) {
        return fetchSync(rawIp, false);
    }

    /**
     * Executes a synchronous (call strictly off the main/Netty thread!) rate-limited IP intelligence lookup.
     * Returns {@code null} when external APIs fail or the token bucket is exhausted so callers never
     * poison long-term caches with empty responses.
     */
    public IpIntelRecord fetchSync(String rawIp, boolean forceDeepProxyCheck) {
        String ip = normalizeIp(rawIp);
        if (ip.isEmpty() || !isPublicRoutableIp(ip)) {
            return null;
        }
        if (!tryAcquireToken()) {
            return null;
        }

        String rdns = resolveRdns(ip);
        String rdnsCity = inferCity(rdns);
        String country = "";
        String city = "";
        String region = "";
        String asn = "";
        String org = "";
        String timezone = "";
        int utcOffsetSec = UNKNOWN_UTC_OFFSET;
        double lat = 0.0;
        double lon = 0.0;
        boolean proxy = false;
        boolean hosting = false;
        boolean mobile = false;
        int riskScore = -1;
        String proxyType = "";
        boolean gotAnyApi = false;

        // 1. Primary lookup: ip-api.com (geo, lat/lon, timezone, offset, ASN, org, proxy/hosting/mobile)
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(
                            "http://ip-api.com/json/" + ip
                                    + "?fields=status,countryCode,regionName,city,lat,lon,timezone,offset,isp,org,as,proxy,hosting,mobile"))
                    .timeout(Duration.ofSeconds(3))
                    .header("User-Agent", USER_AGENT)
                    .GET()
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() == 200 && resp.body() != null && !resp.body().isBlank()) {
                JsonObject obj = JsonParser.parseString(resp.body()).getAsJsonObject();
                if ("success".equalsIgnoreCase(jsonString(obj, "status"))) {
                    gotAnyApi = true;
                    country = jsonString(obj, "countryCode").toUpperCase(Locale.ROOT);
                    region = jsonString(obj, "regionName");
                    city = jsonString(obj, "city");
                    lat = jsonDouble(obj, "lat", 0.0);
                    lon = jsonDouble(obj, "lon", 0.0);
                    timezone = jsonString(obj, "timezone");
                    utcOffsetSec = jsonInt(obj, "offset", UNKNOWN_UTC_OFFSET);
                    String asRaw = jsonString(obj, "as");
                    if (!asRaw.isEmpty()) {
                        String[] parts = splitAsnAndOrg(asRaw);
                        asn = parts[0];
                        org = parts[1];
                    }
                    if (org.isEmpty()) {
                        org = jsonString(obj, "org");
                    }
                    if (org.isEmpty()) {
                        org = jsonString(obj, "isp");
                    }
                    proxy = jsonBoolean(obj, "proxy");
                    hosting = jsonBoolean(obj, "hosting");
                    mobile = jsonBoolean(obj, "mobile");
                }
            }
        } catch (Throwable ignored) {
        }

        // 2. Fallback lookup: ipinfo.io — invoked ONLY when primary failed or missed country/ASN
        if (!gotAnyApi || country.isEmpty() || asn.isEmpty()) {
            try {
                HttpRequest req = HttpRequest.newBuilder(URI.create("https://ipinfo.io/" + ip + "/json"))
                        .timeout(Duration.ofSeconds(3))
                        .header("User-Agent", USER_AGENT)
                        .GET()
                        .build();
                HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (resp.statusCode() == 200 && resp.body() != null && !resp.body().isBlank()) {
                    JsonObject obj = JsonParser.parseString(resp.body()).getAsJsonObject();
                    String c2 = jsonString(obj, "country").toUpperCase(Locale.ROOT);
                    String city2 = jsonString(obj, "city");
                    String reg2 = jsonString(obj, "region");
                    String orgRaw = jsonString(obj, "org");
                    String tz2 = jsonString(obj, "timezone");
                    String loc2 = jsonString(obj, "loc");
                    if (!c2.isEmpty() || !orgRaw.isEmpty()) {
                        gotAnyApi = true;
                    }
                    if (country.isEmpty()) {
                        country = c2;
                    }
                    if (city.isEmpty()) {
                        city = city2;
                    }
                    if (region.isEmpty()) {
                        region = reg2;
                    }
                    if (timezone.isEmpty()) {
                        timezone = tz2;
                    }
                    if (!hasValidCoords(lat, lon) && loc2.contains(",")) {
                        String[] ll = loc2.split(",");
                        if (ll.length == 2) {
                            try {
                                lat = Double.parseDouble(ll[0].trim());
                                lon = Double.parseDouble(ll[1].trim());
                            } catch (NumberFormatException ignored) {
                            }
                        }
                    }
                    if (!orgRaw.isEmpty()) {
                        String[] parts = splitAsnAndOrg(orgRaw);
                        if (asn.isEmpty()) {
                            asn = parts[0];
                        }
                        if (org.isEmpty()) {
                            org = parts[1];
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        // 3. Secondary residential proxy / Tor / hidden VPN check: proxycheck.io v2 (daily-budgeted)
        NetClass prelimClass = classify(this.rules, ip, asn, org, rdns, proxy, hosting, mobile, riskScore, proxyType);
        boolean shouldRunProxyCheck = proxyCheckEnabled
                && (forceDeepProxyCheck || prelimClass != NetClass.VPN_HOSTING)
                && tryAcquireProxyCheckBudget();
        if (shouldRunProxyCheck) {
            try {
                StringBuilder url = new StringBuilder("https://proxycheck.io/v2/")
                        .append(ip)
                        .append("?vpn=1&asn=1&risk=1");
                String key = this.proxyCheckApiKey;
                if (!key.isEmpty()) {
                    url.append("&key=").append(URLEncoder.encode(key, StandardCharsets.UTF_8));
                }
                HttpRequest req = HttpRequest.newBuilder(URI.create(url.toString()))
                        .timeout(Duration.ofSeconds(3))
                        .header("User-Agent", USER_AGENT)
                        .GET()
                        .build();
                HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (resp.statusCode() == 200 && resp.body() != null && !resp.body().isBlank()) {
                    ProxyCheckOutcome pc = parseProxyCheckResponse(ip, resp.body());
                    if (pc.ok()) {
                        gotAnyApi = true;
                        if (pc.riskScore() >= 0) {
                            riskScore = pc.riskScore();
                        }
                        if (pc.isProxy()) {
                            proxy = true;
                        }
                        if (!pc.proxyType().isEmpty()) {
                            proxyType = pc.proxyType();
                        }
                        if (country.isEmpty()) {
                            country = pc.country();
                        }
                        if (region.isEmpty()) {
                            region = pc.region();
                        }
                        if (city.isEmpty()) {
                            city = pc.city();
                        }
                        if (timezone.isEmpty()) {
                            timezone = pc.timezone();
                        }
                        if (!hasValidCoords(lat, lon) && hasValidCoords(pc.lat(), pc.lon())) {
                            lat = pc.lat();
                            lon = pc.lon();
                        }
                        if (asn.isEmpty() && !pc.asn().isEmpty()) {
                            asn = pc.asn();
                        }
                        if (org.isEmpty() && !pc.org().isEmpty()) {
                            org = pc.org();
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        // Never return an empty/failed record so callers do not cache transient errors for 24h
        if (!gotAnyApi && rdns.isEmpty()) {
            return null;
        }
        if (country.isEmpty() && asn.isEmpty() && org.isEmpty()) {
            return null;
        }

        NetClass netClass = classify(this.rules, ip, asn, org, rdns, proxy, hosting, mobile, riskScore, proxyType);
        boolean effHosting = hosting || netClass == NetClass.VPN_HOSTING;
        boolean effProxy = proxy || netClass == NetClass.RESIDENTIAL_PROXY || riskScore >= 66;
        boolean effMobile = mobile || netClass == NetClass.MOBILE_CGNAT;

        return new IpIntelRecord(
                ip,
                country,
                city,
                region,
                rdnsCity,
                asn,
                org,
                rdns,
                netClass,
                effProxy,
                effHosting,
                effMobile,
                lat,
                lon,
                timezone,
                utcOffsetSec,
                riskScore,
                proxyType,
                System.currentTimeMillis()
        );
    }

    /**
     * Attempts to consume one call from the daily {@code proxycheck.io v2} UTC quota.
     */
    public boolean tryAcquireProxyCheckBudget() {
        long today = epochDaySource.getAsLong();
        int dailyCap = this.proxyCheckApiKey.isEmpty()
                ? this.proxyCheckDailyLimitFree
                : this.proxyCheckDailyLimitKeyed;
        if (dailyCap <= 0) {
            return false;
        }
        synchronized (proxyCheckBudgetLock) {
            if (proxyCheckBudgetDay != today) {
                proxyCheckBudgetDay = today;
                proxyCheckUsedToday = 0;
            }
            if (proxyCheckUsedToday >= dailyCap) {
                return false;
            }
            proxyCheckUsedToday++;
            return true;
        }
    }

    /**
     * Attempts to consume one token from the outbound rate-limit token bucket.
     */
    public boolean tryAcquireToken() {
        synchronized (rateLock) {
            long now = nanoTimeSource.getAsLong();
            double elapsedSec = Math.max(0.0, (now - lastRefillNanos) / 1_000_000_000.0);
            tokens = Math.min(maxTokens, tokens + elapsedSec * refillPerSecond);
            lastRefillNanos = now;
            if (tokens >= 1.0) {
                tokens -= 1.0;
                return true;
            }
            return false;
        }
    }

    private static String resolveRdns(String ip) {
        try {
            InetAddress addr = InetAddress.getByName(ip);
            String host = addr.getCanonicalHostName();
            if (host != null && !host.isBlank() && !host.equalsIgnoreCase(ip)) {
                return host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    public static String[] splitAsnAndOrg(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.toUpperCase(Locale.ROOT).startsWith("AS")) {
            int sp = s.indexOf(' ');
            if (sp > 2) {
                return new String[]{s.substring(0, sp).toUpperCase(Locale.ROOT), s.substring(sp + 1).trim()};
            }
            return new String[]{s.toUpperCase(Locale.ROOT), ""};
        }
        return new String[]{"", s};
    }

    private static String jsonString(JsonObject obj, String key) {
        if (obj == null || !obj.has(key)) {
            return "";
        }
        JsonElement el = obj.get(key);
        return (el != null && el.isJsonPrimitive()) ? el.getAsString().trim() : "";
    }

    private static boolean jsonBoolean(JsonObject obj, String key) {
        if (obj == null || !obj.has(key)) {
            return false;
        }
        JsonElement el = obj.get(key);
        return el != null && el.isJsonPrimitive() && el.getAsBoolean();
    }

    private static int jsonInt(JsonObject obj, String key, int fallback) {
        if (obj == null || !obj.has(key)) {
            return fallback;
        }
        JsonElement el = obj.get(key);
        if (el != null && el.isJsonPrimitive()) {
            try {
                return el.getAsInt();
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }

    private static double jsonDouble(JsonObject obj, String key, double fallback) {
        if (obj == null || !obj.has(key)) {
            return fallback;
        }
        JsonElement el = obj.get(key);
        if (el != null && el.isJsonPrimitive()) {
            try {
                return el.getAsDouble();
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }

    public static String formatLocation(String country, String city) {
        String c = country == null ? "" : country.trim();
        String ci = city == null ? "" : city.trim();
        if (c.isEmpty() && ci.isEmpty()) {
            return "—";
        }
        if (ci.isEmpty()) {
            return c;
        }
        if (c.isEmpty()) {
            return ci;
        }
        return c + "/" + ci;
    }

    public static String formatProvider(String asn, String org) {
        return formatProvider(asn, org, "unknown");
    }

    public static String formatProvider(String asn, String org, String unknownLabel) {
        String a = asn == null ? "" : asn.trim();
        String o = org == null ? "" : org.trim();
        if (a.isEmpty() && o.isEmpty()) {
            return unknownLabel != null ? unknownLabel : "unknown";
        }
        if (o.isEmpty()) {
            return a;
        }
        if (a.isEmpty()) {
            return o;
        }
        return a + " · " + o;
    }

    public static String formatUtcOffset(int utcOffsetHours) {
        if (utcOffsetHours == UNKNOWN_UTC_OFFSET || Math.abs(utcOffsetHours) > 14) {
            return "—";
        }
        return utcOffsetHours >= 0 ? ("UTC+" + utcOffsetHours) : ("UTC" + utcOffsetHours);
    }
}
