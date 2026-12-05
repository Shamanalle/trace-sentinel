package com.kasper.tracesentinel.common.ip;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Network class, subnet (IPv4 /24, /20 and IPv6 /64), and resilient IP intelligence classifier.
 *
 * <p>Key guarantees:
 * <ul>
 *   <li>Never caches failed or empty lookups for 24h (returns {@code null} on failure/rate limit).</li>
 *   <li>Token-bucket rate limiter (30 req/min, burst 10) protects external APIs during bot raids.</li>
 *   <li>Primary {@code ip-api.com} lookup with {@code ipinfo.io} fallback only on failure or missing fields.</li>
 *   <li>Deterministic offline ASN + rDNS classifier powered by globalized {@link AsnRules}
 *       ({@code asn-rules.yml}).</li>
 * </ul>
 */
public final class IpIntelClassifier {

    public static final String USER_AGENT = "TraceSentinel/1.0.0";
    public static final double DEFAULT_MAX_TOKENS = 10.0;
    public static final double DEFAULT_REFILL_PER_SECOND = 0.5; // 30 req/min

    public enum NetClass {
        RESIDENTIAL_DEDICATED("net-class.residential-dedicated", "Residential ISP", "Домашний ISP"),
        RESIDENTIAL_DYNAMIC("net-class.residential-dynamic", "Dynamic Residential ISP", "Динамический ISP"),
        MOBILE_CGNAT("net-class.mobile-cgnat", "Mobile / CGNAT", "Мобильная сеть / CGNAT"),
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
            return this == MOBILE_CGNAT || this == VPN_HOSTING;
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

    public record IpIntelRecord(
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
        public boolean isSuspicious() {
            return netClass == NetClass.VPN_HOSTING || proxy || hosting;
        }
    }

    private final AsnRules rules;
    private final LongSupplier nanoTimeSource;
    private final Object rateLock = new Object();
    private final double maxTokens;
    private final double refillPerSecond;
    private double tokens;
    private long lastRefillNanos;
    private final HttpClient httpClient;

    public IpIntelClassifier() {
        this(AsnRules.defaultRules(), System::nanoTime, DEFAULT_MAX_TOKENS, DEFAULT_REFILL_PER_SECOND);
    }

    public IpIntelClassifier(AsnRules rules) {
        this(rules, System::nanoTime, DEFAULT_MAX_TOKENS, DEFAULT_REFILL_PER_SECOND);
    }

    public IpIntelClassifier(LongSupplier nanoTimeSource) {
        this(AsnRules.defaultRules(), nanoTimeSource, DEFAULT_MAX_TOKENS, DEFAULT_REFILL_PER_SECOND);
    }

    public IpIntelClassifier(AsnRules rules, LongSupplier nanoTimeSource) {
        this(rules, nanoTimeSource, DEFAULT_MAX_TOKENS, DEFAULT_REFILL_PER_SECOND);
    }

    public IpIntelClassifier(
            AsnRules rules,
            LongSupplier nanoTimeSource,
            double maxTokens,
            double refillPerSecond
    ) {
        this.rules = rules != null ? rules : AsnRules.defaultRules();
        this.nanoTimeSource = Objects.requireNonNull(nanoTimeSource, "nanoTimeSource");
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
        return classify(AsnRules.defaultRules(), ip, asn, org, rdns, apiProxy, apiHosting, apiMobile);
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
        return classify(this.rules, ip, asn, org, rdns, apiProxy, apiHosting, apiMobile);
    }

    /**
     * Classifies a network offline and deterministically using explicit {@link AsnRules}.
     */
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
        AsnRules activeRules = rules != null ? rules : AsnRules.defaultRules();
        String normAsn = AsnRules.normalizeAsn(asn);
        String normOrg = org == null ? "" : org.trim();
        String normRdns = rdns == null ? "" : rdns.trim();

        if (apiProxy || apiHosting || looksLikeHostingOrVpn(activeRules, normAsn, normOrg, normRdns)) {
            return NetClass.VPN_HOSTING;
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
     * Executes a synchronous (call strictly off the main/Netty thread!) rate-limited IP intelligence lookup.
     * Returns {@code null} when external APIs fail or the token bucket is exhausted so callers never
     * poison long-term caches with empty responses.
     */
    public IpIntelRecord fetchSync(String rawIp) {
        String ip = normalizeIp(rawIp);
        if (ip.isEmpty() || !isPublicRoutableIp(ip)) {
            return null;
        }
        if (!tryAcquireToken()) {
            return null;
        }

        String rdns = resolveRdns(ip);
        String country = "";
        String city = "";
        String asn = "";
        String org = "";
        boolean proxy = false;
        boolean hosting = false;
        boolean mobile = false;
        boolean gotAnyApi = false;

        // 1. Primary lookup: ip-api.com (single call returns geo, ASN, org, proxy/hosting/mobile)
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(
                            "http://ip-api.com/json/" + ip + "?fields=status,countryCode,city,isp,org,as,proxy,hosting,mobile"))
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
                    city = jsonString(obj, "city");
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
                    String orgRaw = jsonString(obj, "org");
                    if (!c2.isEmpty() || !orgRaw.isEmpty()) {
                        gotAnyApi = true;
                    }
                    if (country.isEmpty()) {
                        country = c2;
                    }
                    if (city.isEmpty()) {
                        city = city2;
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

        // Never return an empty/failed record so callers do not cache transient errors for 24h
        if (!gotAnyApi && rdns.isEmpty()) {
            return null;
        }
        if (country.isEmpty() && asn.isEmpty() && org.isEmpty()) {
            return null;
        }

        NetClass netClass = classify(this.rules, ip, asn, org, rdns, proxy, hosting, mobile);
        boolean effHosting = hosting || netClass == NetClass.VPN_HOSTING;
        boolean effMobile = mobile || netClass == NetClass.MOBILE_CGNAT;

        return new IpIntelRecord(
                ip,
                country,
                city,
                asn,
                org,
                rdns,
                netClass,
                proxy,
                effHosting,
                effMobile,
                System.currentTimeMillis()
        );
    }

    /**
     * Attempts to consume one token from the 30 req/min (burst 10) token bucket.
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
}
