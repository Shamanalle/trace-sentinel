package com.kasper.tracesentinel.common;

import com.kasper.tracesentinel.common.ip.AsnRules;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.NetClass;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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

            // VPN & Hosting across global + CIS
            "104.28.15.10,  AS13335, Cloudflare Inc.,        , VPN_HOSTING",
            "185.213.154.2, AS39351, 31173 Services AB,      , VPN_HOSTING",
            "65.108.14.9,   AS24940, Hetzner Online GmbH,    , VPN_HOSTING",
            "54.210.5.9,    AS16509, Amazon.com Inc.,        , VPN_HOSTING",
            "188.68.220.4,  AS49505, Selectel Ltd.,          , VPN_HOSTING",
            "194.87.10.12,  AS210644, Aeza International,    , VPN_HOSTING",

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
    void keywordRdnsApiFlagsAndDedicatedResidentialClassification() {
        // VPN keywords without known ASN
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.10", "AS64511", "ProtonVPN Exit", "", false, false, false));
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.11", "AS64511", "NordVPN Node", "", false, false, false));

        // API proxy/hosting flags take priority
        assertEquals(NetClass.VPN_HOSTING,
                IpIntelClassifier.classify("198.51.100.12", "AS7922", "Comcast Cable", "", true, false, false));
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
