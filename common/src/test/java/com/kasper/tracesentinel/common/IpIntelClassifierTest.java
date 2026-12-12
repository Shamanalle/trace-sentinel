package com.kasper.tracesentinel.common;

import com.kasper.tracesentinel.common.ip.AsnRules;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.GeoRttStatus;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.GeoRttVerdict;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.IpIntelRecord;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.NetClass;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.ProxyCheckOutcome;
import com.kasper.tracesentinel.common.ip.NetworkSurgeTracker;
import com.kasper.tracesentinel.common.ip.NetworkSurgeTracker.SurgeResult;
import com.kasper.tracesentinel.common.ip.RdnsCityRules;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.*;

class IpIntelClassifierTest {

    @Test
    void ipNormalizationHandlesMappedIpv4LeadingSlashAndZoneIds() {
        assertEquals("203.0.113.42", IpIntelClassifier.normalizeIp("::ffff:203.0.113.42"));
        assertEquals("203.0.113.42", IpIntelClassifier.normalizeIp("::FFFF:203.0.113.42"));
        assertEquals("198.51.100.7", IpIntelClassifier.normalizeIp("/198.51.100.7"));
        assertEquals("fe80::1", IpIntelClassifier.normalizeIp("FE80::1%eth0"));
        assertEquals("2001:db8::1", IpIntelClassifier.normalizeIp(" /2001:DB8::1%lo0 "));
        assertEquals("", IpIntelClassifier.normalizeIp(null));
        assertEquals("", IpIntelClassifier.normalizeIp("   "));
    }

    @Test
    void publicRoutableAndRfc6598CgnatChecks() {
        // Public routable IPv4 & IPv6
        assertTrue(IpIntelClassifier.isPublicRoutableIp("8.8.8.8"));
        assertTrue(IpIntelClassifier.isPublicRoutableIp("203.0.113.10"));
        assertTrue(IpIntelClassifier.isPublicRoutableIp("::ffff:1.1.1.1"));
        assertTrue(IpIntelClassifier.isPublicRoutableIp("2606:4700:4700::1111"));

        // Non-routable ranges
        assertFalse(IpIntelClassifier.isPublicRoutableIp("10.0.0.1"));         // RFC1918
        assertFalse(IpIntelClassifier.isPublicRoutableIp("172.16.10.2"));      // RFC1918
        assertFalse(IpIntelClassifier.isPublicRoutableIp("192.168.1.50"));     // RFC1918
        assertFalse(IpIntelClassifier.isPublicRoutableIp("127.0.0.1"));        // Loopback v4
        assertFalse(IpIntelClassifier.isPublicRoutableIp("::1"));              // Loopback v6
        assertFalse(IpIntelClassifier.isPublicRoutableIp("100.64.0.1"));       // RFC6598 CGNAT start
        assertFalse(IpIntelClassifier.isPublicRoutableIp("100.127.255.254"));  // RFC6598 CGNAT end
        assertFalse(IpIntelClassifier.isPublicRoutableIp("169.254.10.20"));    // Link-local v4
        assertFalse(IpIntelClassifier.isPublicRoutableIp("fe80::1%eth0"));     // Link-local v6
        assertFalse(IpIntelClassifier.isPublicRoutableIp("0.0.0.0"));          // 0.0.0.0/8
        assertFalse(IpIntelClassifier.isPublicRoutableIp("0.12.34.56"));       // 0.0.0.0/8
        assertFalse(IpIntelClassifier.isPublicRoutableIp("224.0.0.1"));        // Multicast
        assertFalse(IpIntelClassifier.isPublicRoutableIp(""));
        assertFalse(IpIntelClassifier.isPublicRoutableIp("not-an-ip"));

        // RFC6598 CGNAT boundary checks
        assertTrue(IpIntelClassifier.isRfc6598Cgnat("100.64.0.0"));
        assertTrue(IpIntelClassifier.isRfc6598Cgnat("100.100.42.7"));
        assertTrue(IpIntelClassifier.isRfc6598Cgnat("100.127.255.255"));
        assertFalse(IpIntelClassifier.isRfc6598Cgnat("100.63.255.255"));
        assertFalse(IpIntelClassifier.isRfc6598Cgnat("100.128.0.1"));
        assertFalse(IpIntelClassifier.isRfc6598Cgnat("8.8.8.8"));
        assertFalse(IpIntelClassifier.isRfc6598Cgnat("2001:db8::1"));
    }

    @Test
    void subnetHelpersIpv4AndIpv6() {
        // IPv4 /24
        assertEquals("198.51.100.", IpIntelClassifier.subnet24("198.51.100.42"));
        assertEquals("198.51.100.", IpIntelClassifier.subnet24("::ffff:198.51.100.99"));
        assertEquals("", IpIntelClassifier.subnet24("2001:db8::1"));

        // IPv4 /20 bitmasking (third octet & 0xF0)
        assertEquals("198.51.96.0/20", IpIntelClassifier.subnet20("198.51.96.1"));
        assertEquals("198.51.96.0/20", IpIntelClassifier.subnet20("198.51.103.42"));
        assertEquals("198.51.96.0/20", IpIntelClassifier.subnet20("198.51.111.254"));
        assertEquals("198.51.112.0/20", IpIntelClassifier.subnet20("198.51.112.1"));
        assertEquals("", IpIntelClassifier.subnet20("2001:db8::1"));

        // IPv6 /64 subscriber prefix
        String prefixA = IpIntelClassifier.subnet64("2001:db8:85a3:1::8a2e:370:7334");
        String prefixB = IpIntelClassifier.subnet64("2001:0db8:85a3:0001:ffff:1234:5678:9abc");
        String prefixC = IpIntelClassifier.subnet64("2001:db8:85a3:2::1");
        assertEquals("2001:0db8:85a3:0001::/64", prefixA);
        assertEquals(prefixA, prefixB);
        assertNotEquals(prefixA, prefixC);
        assertEquals("", IpIntelClassifier.subnet64("198.51.100.42"));
    }

    @ParameterizedTest
    @CsvSource({
            // Mobile CGNAT across US / EU / APAC / CIS
            "172.58.10.5,   AS21928, T-Mobile USA Inc.,      , MOBILE_CGNAT",
            "107.77.200.12, AS20057, AT&T Mobility LLC,      , MOBILE_CGNAT",
            "174.202.15.8,  AS22394, Verizon Wireless,       , MOBILE_CGNAT",
            "109.42.10.22,  AS3209,  Vodafone GmbH,          , MOBILE_CGNAT",
            "90.10.5.3,     AS3215,  Orange S.A.,            , MOBILE_CGNAT",
            "49.36.120.4,   AS55836, Reliance Jio Infocomm,  , MOBILE_CGNAT",
            "83.149.21.9,   AS25159, MegaFon PJSC,           , MOBILE_CGNAT",

            // VPN, Tor & Hosting across global + CIS (including v1.1.0 additions)
            "104.28.15.10,  AS13335, Cloudflare Inc.,        , VPN_HOSTING",
            "185.213.154.2, AS39351, 31173 Services AB,      , VPN_HOSTING",
            "65.108.14.9,   AS24940, Hetzner Online GmbH,    , VPN_HOSTING",
            "54.210.5.9,    AS16509, Amazon.com Inc.,        , VPN_HOSTING",
            "188.68.220.4,  AS49505, Selectel Ltd.,          , VPN_HOSTING",
            "194.87.10.12,  AS210644, Aeza International,    , VPN_HOSTING",
            "185.220.101.5, AS60729, Stiftung Erneuerbare,   , VPN_HOSTING",
            "185.220.100.8, AS205100, F3 Netze e.V.,         , VPN_HOSTING",
            "185.195.24.1,  AS197540, netcup GmbH,           , VPN_HOSTING",
            "193.233.15.2,  AS214320, VPS Provider,          , VPN_HOSTING",
            "45.140.10.3,   AS212083, Cloud Node,            , VPN_HOSTING",

            // Dynamic Residential ISPs across US / EU / APAC / CIS
            "73.15.44.8,    AS7922,  Comcast Cable,          , RESIDENTIAL_DYNAMIC",
            "84.132.10.9,   AS3320,  Deutsche Telekom AG,    , RESIDENTIAL_DYNAMIC",
            "95.165.44.2,   AS12389, PJSC Rostelecom,        , RESIDENTIAL_DYNAMIC",
            "118.238.10.5,  AS4713,  NTT Communications,     , RESIDENTIAL_DYNAMIC"
    })
    void globalBundledAsnRulesClassifyRegionsAccurately(
            String ip, String asn, String org, String rdns, NetClass expected
    ) {
        NetClass actual = IpIntelClassifier.classify(ip, asn, org, rdns == null ? "" : rdns, false, false, false);
        assertEquals(expected, actual, "Unexpected classification for " + asn + " (" + org + ")");
    }

    @Test
    void keywordRdnsApiFlagsResidentialProxyAndDedicatedResidentialClassification() {
        // VPN / proxy / tunnel keywords without known ASN
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.10", "AS64511", "ProtonVPN Exit", "", false, false, false));
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.11", "AS64511", "NordVPN Node", "", false, false, false));
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.14", "AS64511", "Custom Relay", "vless-node-01.example.net", false, false, false));
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.15", "AS64511", "BrightData Proxy", "", false, false, false));
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.16", "AS64511", "Generic", "exit-node-1.example.org", false, false, false));

        // Residential ISP flagged as proxy (non-hosting) -> RESIDENTIAL_PROXY (shared pool)
        assertEquals(NetClass.RESIDENTIAL_PROXY,
                IpIntelClassifier.classify("198.51.100.12", "AS7922", "Comcast Cable", "", true, false, false));
        assertTrue(NetClass.RESIDENTIAL_PROXY.isSharedPool());
        assertFalse(NetClass.RESIDENTIAL_PROXY.isCleanResidential());

        // Hosting flag always resolves to VPN_HOSTING
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.13", "AS7922", "Comcast Cable", "", false, true, false));

        // RFC6598 CGNAT IP -> MOBILE_CGNAT
        assertEquals(NetClass.MOBILE_CGNAT,
                IpIntelClassifier.classify("100.64.25.10", "", "", "", false, false, false));

        // Broadband rDNS overrides dual-use mobile carrier ASN (fixed home fiber customer)
        assertEquals(NetClass.RESIDENTIAL_DYNAMIC,
                IpIntelClassifier.classify("91.64.10.2", "AS3209", "Vodafone GmbH", "dsl-broadband-91-64.vodafone.de", false, false, false));

        // Dedicated residential (clean ASN not in dynamic/mobile/hosting, no dynamic broadband rDNS marker)
        assertEquals(NetClass.RESIDENTIAL_DEDICATED,
                IpIntelClassifier.classify("198.51.100.20", "AS64500", "Local Fiber ISP", "ip-198-51-100-20.localfiber.net", false, false, false));

        // Broadband rDNS marker classifies unknown residential ASN as RESIDENTIAL_DYNAMIC
        assertEquals(NetClass.RESIDENTIAL_DYNAMIC,
                IpIntelClassifier.classify("198.51.100.22", "AS64500", "Local Fiber ISP", "dsl-198-51-100-22.localfiber.net", false, false, false));

        // Clean unknown when zero metadata
        assertEquals(NetClass.UNKNOWN,
                IpIntelClassifier.classify("198.51.100.21", "", "", "", false, false, false));
    }

    @Test
    void globalRdnsCityParsingCoversUsEuApacCisAndRejectsHostingAndUnscopedShortCodes(@TempDir Path tempDir) throws IOException {
        // North America (ISP-scoped short codes & full names)
        assertEquals("Seattle", IpIntelClassifier.inferCityFromRdns("c-73-15-44-8.hsd1.sea.comcast.net"));
        assertEquals("New York", IpIntelClassifier.inferCityFromRdns("pool-108-20-1-2.nyc01.verizon.net"));
        assertEquals("Toronto", IpIntelClassifier.inferCityFromRdns("host-toronto-02.rogers.com"));

        // Europe & UK
        assertEquals("Frankfurt", IpIntelClassifier.inferCityFromRdns("dsl-fra02.vodafone.de"));
        assertEquals("Berlin", IpIntelClassifier.inferCityFromRdns("host-ber01.t-ipconnect.de"));
        assertEquals("London", IpIntelClassifier.inferCityFromRdns("user-lon03.btcentralplus.com"));
        assertEquals("Warsaw", IpIntelClassifier.inferCityFromRdns("host-warsaw-44.tpnet.pl"));

        // APAC
        assertEquals("Tokyo", IpIntelClassifier.inferCityFromRdns("user-tyo01.ocn.ne.jp"));
        assertEquals("Sydney", IpIntelClassifier.inferCityFromRdns("sub-syd04.telstra.net"));
        assertEquals("Singapore", IpIntelClassifier.inferCityFromRdns("cust-singapore-1.singnet.com.sg"));

        // CIS
        assertEquals("Yekaterinburg", IpIntelClassifier.inferCityFromRdns("95-165-44-2-ekb01.broadband.rostelecom.ru"));
        assertEquals("Moscow", IpIntelClassifier.inferCityFromRdns("dynamicip-msk02.ertelecom.ru"));
        assertEquals("Novosibirsk", IpIntelClassifier.inferCityFromRdns("user-nsk03.sibnet.ru"));
        assertEquals("Almaty", IpIntelClassifier.inferCityFromRdns("cust-almaty-01.kazakhtelecom.kz"));

        // Short 2-3 letter codes MUST NOT fire on unrelated domains without matching regional ISP domain markers
        assertEquals("", IpIntelClassifier.inferCityFromRdns("server-fra.example.com"));
        assertEquals("", IpIntelClassifier.inferCityFromRdns("host-nyc.company.org"));
        assertEquals("", IpIntelClassifier.inferCityFromRdns("node-msk.randomdomain.io"));
        assertEquals("", IpIntelClassifier.inferCityFromRdns("app-tyo.mycloud.example"));

        // Hosting/VPN/Tor hostnames MUST NEVER infer a residential city, even with city tokens
        assertEquals("", IpIntelClassifier.inferCityFromRdns("vps-frankfurt-01.hetzner.de"));
        assertEquals("", IpIntelClassifier.inferCityFromRdns("nyc3.digitalocean.com"));
        assertEquals("", IpIntelClassifier.inferCityFromRdns("tor-exit-moscow.example.ru"));
        assertEquals("", IpIntelClassifier.inferCityFromRdns("moscow-01.nordvpn.com"));
        assertEquals("", IpIntelClassifier.inferCityFromRdns(""));
        assertEquals("", IpIntelClassifier.inferCityFromRdns(null));

        // Loose city matching across transliterations and regional suffixes
        assertTrue(IpIntelClassifier.sameCityLoose("Yekaterinburg", "Ekaterinburg"));
        assertTrue(IpIntelClassifier.sameCityLoose("Frankfurt", "Frankfurt am Main"));
        assertTrue(IpIntelClassifier.sameCityLoose("Kyiv", "Kiev"));
        assertTrue(IpIntelClassifier.sameCityLoose("Saint Petersburg", "St Petersburg"));
        assertFalse(IpIntelClassifier.sameCityLoose("Berlin", "Munich"));

        // Custom YAML rDNS rules loading
        String customRdnsYaml = """
                ignored-prefixes:
                  - pool
                full-city-tokens:
                  atlantis: "Atlantis"
                scoped-short-codes:
                  custom-isp:
                    domain-markers:
                      - ".mycustomisp.net"
                    codes:
                      atl: "Atlantis"
                city-aliases:
                  - ["Atlantis", "Lost City"]
                """;
        Path rdnsPath = tempDir.resolve("custom-rdns.yml");
        Files.writeString(rdnsPath, customRdnsYaml, StandardCharsets.UTF_8);
        RdnsCityRules customRdns = RdnsCityRules.load(rdnsPath);
        assertEquals("Atlantis", customRdns.inferCity("pool-atl02.mycustomisp.net", AsnRules.defaultRules()));
        assertEquals("", customRdns.inferCity("pool-atl02.unrelated.net", AsnRules.defaultRules()));
        assertTrue(customRdns.sameCityLoose("Atlantis", "Lost City"));
    }

    @Test
    void physicalGeoRttVerificationAndHighJitterAntiFalsePositiveGuard() {
        // Server hosted in Frankfurt, DE
        double fraLat = 50.1109;
        double fraLon = 8.6821;
        // Berlin, DE (~424 km)
        double berLat = 52.5200;
        double berLon = 13.4050;
        // New York, US (~6200 km)
        double nycLat = 40.7128;
        double nycLon = -74.0060;

        double fraToNyc = IpIntelClassifier.haversineKm(fraLat, fraLon, nycLat, nycLon);
        assertTrue(fraToNyc > 6000.0 && fraToNyc < 6400.0, "Expected ~6200 km FRA-NYC, got " + fraToNyc);
        double fraToBer = IpIntelClassifier.haversineKm(fraLat, fraLon, berLat, berLon);
        assertTrue(fraToBer > 400.0 && fraToBer < 450.0, "Expected ~424 km FRA-BER, got " + fraToBer);

        IpIntelRecord berlinIntel = new IpIntelRecord(
                "84.132.10.9", "DE", "Berlin", "Berlin", "Berlin",
                "AS3320", "Deutsche Telekom", "host-ber01.t-ipconnect.de",
                NetClass.RESIDENTIAL_DYNAMIC, false, false, false,
                berLat, berLon, "Europe/Berlin", 3600, 0, "", 1_750_000_000_000L
        );
        IpIntelRecord nycIntel = new IpIntelRecord(
                "73.15.44.8", "US", "New York", "NY", "New York",
                "AS7922", "Comcast", "pool.nyc.comcast.net",
                NetClass.RESIDENTIAL_DYNAMIC, false, false, false,
                nycLat, nycLon, "America/New_York", -18000, 0, "", 1_750_000_000_000L
        );

        // 1. Direct consistent route: Frankfurt <-> Berlin at 22 ms
        GeoRttVerdict consistent = IpIntelClassifier.evaluateGeoRtt(berlinIntel, 22, 24, 2, 10, fraLat, fraLon);
        assertEquals(GeoRttStatus.CONSISTENT, consistent.status());
        assertFalse(consistent.status().isMismatch());

        // 2. Physically impossible fast: GeoIP claims New York (~6200 km, floor ~42 ms) yet min RTT is 15 ms
        GeoRttVerdict impossibleFast = IpIntelClassifier.evaluateGeoRtt(nycIntel, 15, 17, 2, 8, fraLat, fraLon);
        assertEquals(GeoRttStatus.IMPOSSIBLE_FAST, impossibleFast.status());
        assertTrue(impossibleFast.status().isMismatch());

        // 3. Stable high overhead: Berlin (~424 km, direct norm <= 67 ms, threshold 112 ms) with steady 145 ms & jitter 4 ms
        GeoRttVerdict highOverhead = IpIntelClassifier.evaluateGeoRtt(berlinIntel, 145, 148, 4, 8, fraLat, fraLon);
        assertEquals(GeoRttStatus.HIGH_OVERHEAD, highOverhead.status());
        assertTrue(highOverhead.status().isMismatch());

        // 4. CRITICAL Anti-FP: High jitter (> 35 ms = unstable Wi-Fi / cellular lag) MUST NOT trigger HIGH_OVERHEAD
        GeoRttVerdict highJitterLag = IpIntelClassifier.evaluateGeoRtt(berlinIntel, 145, 195, 42, 10, fraLat, fraLon);
        assertEquals(GeoRttStatus.CONSISTENT, highJitterLag.status(),
                "High jitter (>35 ms) must be treated as Wi-Fi/mobile lag, not VPN HIGH_OVERHEAD");

        // 5. Insufficient samples (< 4) or missing coords -> UNKNOWN
        assertEquals(GeoRttStatus.UNKNOWN,
                IpIntelClassifier.evaluateGeoRtt(berlinIntel, 22, 24, 2, 3, fraLat, fraLon).status());
        assertEquals(GeoRttStatus.UNKNOWN,
                IpIntelClassifier.evaluateGeoRtt(berlinIntel, 22, 24, 2, 10, Double.NaN, Double.NaN).status());
    }

    @Test
    void proxyCheckV2ParserDiscardsGenericNonProxyLabelsAndEnforcesDailyBudget() {
        String ip = "73.15.44.8";

        // CRITICAL Anti-FP: proxy="no" + type="Residential" + risk=0 MUST NOT populate proxyType or classify as RESIDENTIAL_PROXY
        String cleanResidentialJson = """
                {
                  "status": "ok",
                  "73.15.44.8": {
                    "asn": "AS7922",
                    "provider": "Comcast Cable Communications",
                    "isocode": "US",
                    "region": "Washington",
                    "city": "Seattle",
                    "latitude": 47.6062,
                    "longitude": -122.3321,
                    "timezone": "America/Los_Angeles",
                    "proxy": "no",
                    "type": "Residential",
                    "risk": 0
                  }
                }
                """;
        ProxyCheckOutcome cleanRes = IpIntelClassifier.parseProxyCheckResponse(ip, cleanResidentialJson);
        assertTrue(cleanRes.ok());
        assertFalse(cleanRes.isProxy());
        assertEquals(0, cleanRes.riskScore());
        assertEquals("", cleanRes.proxyType(), "Generic 'Residential' label on proxy='no' MUST be discarded");
        assertEquals(NetClass.RESIDENTIAL_DYNAMIC, IpIntelClassifier.classify(
                ip, cleanRes.asn(), cleanRes.org(), "", cleanRes.isProxy(), false, false, cleanRes.riskScore(), cleanRes.proxyType()
        ));

        // Clean Business & Wireless with proxy="no" and risk < 50 must also clear proxyType
        String cleanBusinessJson = """
                {"status":"ok","73.15.44.8":{"proxy":"no","type":"Business","risk":12,"asn":"AS64500","organisation":"Office Fiber"}}
                """;
        ProxyCheckOutcome cleanBiz = IpIntelClassifier.parseProxyCheckResponse(ip, cleanBusinessJson);
        assertTrue(cleanBiz.ok());
        assertEquals("", cleanBiz.proxyType());
        assertEquals(NetClass.RESIDENTIAL_DEDICATED, IpIntelClassifier.classify(
                ip, cleanBiz.asn(), cleanBiz.org(), "", cleanBiz.isProxy(), false, false, cleanBiz.riskScore(), cleanBiz.proxyType()
        ));

        String cleanWirelessJson = """
                {"status":"ok","73.15.44.8":{"proxy":"no","type":"Wireless","risk":25,"asn":"AS21928","organisation":"T-Mobile USA"}}
                """;
        ProxyCheckOutcome cleanCell = IpIntelClassifier.parseProxyCheckResponse(ip, cleanWirelessJson);
        assertTrue(cleanCell.ok());
        assertEquals("", cleanCell.proxyType());
        assertEquals(NetClass.MOBILE_CGNAT, IpIntelClassifier.classify(
                ip, cleanCell.asn(), cleanCell.org(), "", cleanCell.isProxy(), false, true, cleanCell.riskScore(), cleanCell.proxyType()
        ));

        // Actual residential proxy: proxy="yes", type="Compromised Server", risk=82 -> RESIDENTIAL_PROXY
        String compromisedProxyJson = """
                {"status":"ok","73.15.44.8":{"proxy":"yes","type":"Compromised Server","risk":82,"asn":"AS7922","organisation":"Comcast Cable"}}
                """;
        ProxyCheckOutcome resProxy = IpIntelClassifier.parseProxyCheckResponse(ip, compromisedProxyJson);
        assertTrue(resProxy.ok());
        assertTrue(resProxy.isProxy());
        assertEquals(82, resProxy.riskScore());
        assertEquals("Compromised Server", resProxy.proxyType());
        assertEquals(NetClass.RESIDENTIAL_PROXY, IpIntelClassifier.classify(
                ip, resProxy.asn(), resProxy.org(), "", resProxy.isProxy(), false, false, resProxy.riskScore(), resProxy.proxyType()
        ));

        // Explicit VPN / Tor type -> VPN_HOSTING
        String vpnTypeJson = """
                {"status":"ok","73.15.44.8":{"proxy":"yes","type":"VPN","risk":66,"asn":"AS64500","organisation":"Generic Net"}}
                """;
        ProxyCheckOutcome vpnOut = IpIntelClassifier.parseProxyCheckResponse(ip, vpnTypeJson);
        assertEquals(NetClass.VPN_HOSTING, IpIntelClassifier.classify(
                ip, vpnOut.asn(), vpnOut.org(), "", vpnOut.isProxy(), false, false, vpnOut.riskScore(), vpnOut.proxyType()
        ));

        String torTypeJson = """
                {"status":"ok","73.15.44.8":{"proxy":"yes","type":"Tor","risk":95,"asn":"AS64500","organisation":"Generic Net"}}
                """;
        ProxyCheckOutcome torOut = IpIntelClassifier.parseProxyCheckResponse(ip, torTypeJson);
        assertEquals(NetClass.VPN_HOSTING, IpIntelClassifier.classify(
                ip, torOut.asn(), torOut.org(), "", torOut.isProxy(), false, false, torOut.riskScore(), torOut.proxyType()
        ));

        // Daily UTC quota limiter (free cap = 85, keyed cap = 900, UTC day rollover resets)
        AtomicLong epochDay = new AtomicLong(20_500L);
        IpIntelClassifier budgeted = new IpIntelClassifier(
                AsnRules.defaultRules(), RdnsCityRules.defaultRules(),
                System::nanoTime, epochDay::get,
                IpIntelClassifier.DEFAULT_MAX_TOKENS, IpIntelClassifier.DEFAULT_REFILL_PER_SECOND
        );
        budgeted.configureProxyCheck(true, "", 85, 900);
        for (int i = 0; i < 85; i++) {
            assertTrue(budgeted.tryAcquireProxyCheckBudget(), "Free proxycheck budget call #" + (i + 1) + " should succeed");
        }
        assertFalse(budgeted.tryAcquireProxyCheckBudget(), "86th free proxycheck call on same UTC day must be blocked");

        // Advancing UTC epoch day resets budget cleanly
        epochDay.incrementAndGet();
        assertTrue(budgeted.tryAcquireProxyCheckBudget(), "Next UTC day must reset proxycheck quota");

        // Providing an API key unlocks the keyed daily limit
        budgeted.configureProxyCheck(true, "test-api-key", 85, 120);
        for (int i = 1; i < 120; i++) {
            assertTrue(budgeted.tryAcquireProxyCheckBudget());
        }
        assertFalse(budgeted.tryAcquireProxyCheckBudget());
    }

    @Test
    void networkSurgeTrackerTriggersAtThresholdDeduplicatesExpiresAndStaysBounded() {
        long windowMs = 30L * 60_000L;
        NetworkSurgeTracker tracker = new NetworkSurgeTracker(windowMs, 4, 32, 32);
        long t0 = 1_750_000_000_000L;

        UUID u1 = UUID.randomUUID();
        UUID u2 = UUID.randomUUID();
        UUID u3 = UUID.randomUUID();
        UUID u4 = UUID.randomUUID();
        UUID u5 = UUID.randomUUID();

        // First 3 distinct joins + duplicate join by u1 do not trigger
        assertEquals(new SurgeResult(1, false), tracker.recordSubnet20Hit("198.51.96.0/20", u1, t0));
        assertEquals(new SurgeResult(1, false), tracker.recordSubnet20Hit("198.51.96.0/20", u1, t0 + 1000L));
        assertEquals(new SurgeResult(2, false), tracker.recordSubnet20Hit("198.51.96.0/20", u2, t0 + 2000L));
        assertEquals(new SurgeResult(3, false), tracker.recordSubnet20Hit("198.51.96.0/20", u3, t0 + 3000L));

        // 4th unique fresh join hits threshold and fires newlyTriggered = true
        assertEquals(new SurgeResult(4, true), tracker.recordSubnet20Hit("198.51.96.0/20", u4, t0 + 4000L));
        // 5th within same window keeps counting without re-spamming alert
        assertEquals(new SurgeResult(5, false), tracker.recordSubnet20Hit("198.51.96.0/20", u5, t0 + 5000L));
        assertEquals(5, tracker.getSubnet20Count("198.51.96.0/20", t0 + 6000L));

        // ASN surge tracking normalizes case
        assertFalse(tracker.recordAsnHit("as24940", u1, t0).newlyTriggered());
        assertFalse(tracker.recordAsnHit("AS24940", u2, t0 + 1000L).newlyTriggered());
        assertFalse(tracker.recordAsnHit("24940", u3, t0 + 2000L).newlyTriggered());
        assertTrue(tracker.recordAsnHit("AS24940", u4, t0 + 3000L).newlyTriggered());
        assertEquals(4, tracker.getAsnCount("as24940", t0 + 4000L));

        // Window expiry resets active counts and re-arms future alerts
        long afterWindow = t0 + windowMs + 60_000L;
        assertEquals(0, tracker.getSubnet20Count("198.51.96.0/20", afterWindow));
        tracker.prune(afterWindow);
        assertEquals(0, tracker.trackedSubnetBuckets());
        assertEquals(0, tracker.trackedAsnBuckets());

        // Bounded bucket eviction guarantees fixed memory ceiling
        for (int i = 0; i < 60; i++) {
            tracker.recordSubnet20Hit("198.51." + i + ".0/20", UUID.randomUUID(), afterWindow);
        }
        assertTrue(tracker.trackedSubnetBuckets() <= 32,
                "Subnet bucket count must stay <= maxBuckets (32), got " + tracker.trackedSubnetBuckets());
    }

    @Test
    void customYamlAsnRulesOverrideDefaultClassifier(@TempDir Path tempDir) throws IOException {
        String customYaml = """
                hosting-vpn-asns:
                  - AS64512
                mobile-cgnat-asns:
                  - AS64513
                dynamic-residential-asns:
                  - AS64514
                hosting-keywords:
                  - customstealthvpn
                """;

        AsnRules fromStream = AsnRules.load(new ByteArrayInputStream(customYaml.getBytes(StandardCharsets.UTF_8)));
        Path yamlFile = tempDir.resolve("custom-asn-rules.yml");
        Files.writeString(yamlFile, customYaml, StandardCharsets.UTF_8);
        AsnRules fromFile = AsnRules.load(yamlFile);

        IpIntelClassifier customClassifier = new IpIntelClassifier(fromFile);
        assertEquals(NetClass.VPN_HOSTING,
                customClassifier.classifyWithRules("203.0.113.1", "AS64512", "Custom Co", "", false, false, false));
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify(fromStream, "203.0.113.2", "AS64999", "CustomStealthVPN LLC", "", false, false, false));
        assertEquals(NetClass.MOBILE_CGNAT,
                customClassifier.classifyWithRules("203.0.113.3", "AS64513", "Cell Carrier", "", false, false, false));
        assertEquals(NetClass.RESIDENTIAL_DYNAMIC,
                customClassifier.classifyWithRules("203.0.113.4", "AS64514", "Home Net", "", false, false, false));
        // AS24940 (Hetzner) is NOT in this minimal custom ruleset, proving override isolation
        assertEquals(NetClass.RESIDENTIAL_DEDICATED,
                customClassifier.classifyWithRules("203.0.113.5", "AS24940", "Generic ISP", "", false, false, false));
    }

    @Test
    void deterministicTokenBucketBurstAndThirtyPerMinuteRefill() {
        AtomicLong clockNanos = new AtomicLong(1_000_000_000L);
        IpIntelClassifier classifier = new IpIntelClassifier(clockNanos::get);

        // Initial burst of 10 passes immediately
        for (int i = 0; i < 10; i++) {
            assertTrue(classifier.tryAcquireToken(), "Burst token #" + (i + 1) + " should succeed");
        }
        // 11th denied immediately
        assertFalse(classifier.tryAcquireToken(), "11th call without time elapsed must be denied");

        // +1.999s is still shy of 1 token at 0.5 tok/sec (30 req/min)
        clockNanos.addAndGet(1_999_000_000L);
        assertFalse(classifier.tryAcquireToken(), "Token should not refill before 2.0s elapsed");

        // Reaching +2.0s refills exactly 1 token
        clockNanos.addAndGet(1_000_000L);
        assertTrue(classifier.tryAcquireToken(), "1 token should be available after +2.0s");
        assertFalse(classifier.tryAcquireToken(), "Second call right after 1-token refill must be denied");

        // +60s refills up to max burst cap (10), never beyond
        clockNanos.addAndGet(60_000_000_000L);
        for (int i = 0; i < 10; i++) {
            assertTrue(classifier.tryAcquireToken(), "Post-refill burst token #" + (i + 1) + " should succeed");
        }
        assertFalse(classifier.tryAcquireToken(), "Bucket must cap at maxTokens=10");

        // Local/private IPs return null immediately without consuming tokens
        clockNanos.addAndGet(2_000_000_000L); // 1 token available
        assertNull(classifier.fetchSync("127.0.0.1"));
        assertNull(classifier.fetchSync("192.168.1.1"));
        assertNull(classifier.fetchSync("100.64.0.1"));
        assertTrue(classifier.tryAcquireToken(), "Private IP fetchSync must not consume rate-limit tokens");
    }
}
