package com.kasper.tracesentinel.common;

import com.kasper.tracesentinel.common.antiraid.AntiRaidCore;
import com.kasper.tracesentinel.common.antiraid.AntiRaidCore.CrossAccountSpamDetector;
import com.kasper.tracesentinel.common.antiraid.AntiRaidCore.IpWindowCounter;
import com.kasper.tracesentinel.common.antiraid.AntiRaidCore.SpamVerdict;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AntiRaidCoreTest {

    @Test
    void ipWindowCounterCountsExpiresAndResetsInConstantTime() {
        IpWindowCounter counter = new IpWindowCounter(10_000L);
        long windowMs = 5_000L;

        assertEquals(1, counter.incrementAndGet(10_000L, windowMs));
        assertEquals(2, counter.incrementAndGet(12_000L, windowMs));
        assertEquals(3, counter.incrementAndGet(15_000L, windowMs)); // inclusive boundary
        assertEquals(3, counter.getCount(15_000L, windowMs));
        assertFalse(counter.isExpired(15_000L, windowMs));

        // 1ms past window -> expired & zero count
        assertTrue(counter.isExpired(15_001L, windowMs));
        assertEquals(0, counter.getCount(15_001L, windowMs));

        // Next increment resets window cleanly to 1
        assertEquals(1, counter.incrementAndGet(15_001L, windowMs));
        assertFalse(counter.isExpired(15_001L, windowMs));
        assertEquals(2, counter.incrementAndGet(19_500L, windowMs));
    }

    @Test
    void homoglyphFoldingAndSpamNormalizationStripColorsCollapseRunsAndPreserveDigits() {
        // Explicit Cyrillic -> Latin homoglyph folding (lower & upper)
        assertEquals('a', AntiRaidCore.foldHomoglyph('а'));
        assertEquals('a', AntiRaidCore.foldHomoglyph('А'));
        assertEquals('b', AntiRaidCore.foldHomoglyph('в'));
        assertEquals('c', AntiRaidCore.foldHomoglyph('с'));
        assertEquals('e', AntiRaidCore.foldHomoglyph('е'));
        assertEquals('e', AntiRaidCore.foldHomoglyph('ё'));
        assertEquals('h', AntiRaidCore.foldHomoglyph('н'));
        assertEquals('k', AntiRaidCore.foldHomoglyph('к'));
        assertEquals('m', AntiRaidCore.foldHomoglyph('м'));
        assertEquals('o', AntiRaidCore.foldHomoglyph('о'));
        assertEquals('p', AntiRaidCore.foldHomoglyph('р'));
        assertEquals('t', AntiRaidCore.foldHomoglyph('т'));
        assertEquals('y', AntiRaidCore.foldHomoglyph('у'));
        assertEquals('x', AntiRaidCore.foldHomoglyph('х'));
        assertEquals('z', AntiRaidCore.foldHomoglyph('z'));

        // Cyrillic/Latin mix + legacy §/& + hex &#RRGGBB color codes + repeated characters + IP digits
        String obfuscated = "§c&lЗaйди &#FF00AAнa &eсервееееер §#00FF00play.spаm.net 192.168.0.1!!!";
        // Pure Cyrillic lookalikes replaced with ASCII equivalents
        String latinized = "Зайди на сервеер play.spam.net 192.168.0.1";

        String normA = AntiRaidCore.normalizeForSpamDetection(obfuscated);
        String normB = AntiRaidCore.normalizeForSpamDetection(latinized);

        assertEquals(normB, normA, "Color-coded Cyrillic/Latin homoglyph spam must collapse identically");
        assertTrue(normA.contains("19216801"), "Digits must be preserved for IP/port ads");
        assertFalse(normA.contains("eee"), "Runs longer than 2 identical chars must collapse to 2");

        // Explicit repetition collapse check
        assertEquals("heelloo", AntiRaidCore.normalizeForSpamDetection("Heeeeeellooooo!!!!"));
        assertEquals("", AntiRaidCore.normalizeForSpamDetection(null));
        assertEquals("", AntiRaidCore.normalizeForSpamDetection(""));
    }

    @Test
    void buildSpamSignatureKeysCatchRandomizedBotTails() {
        assertTrue(AntiRaidCore.buildSpamSignatureKeys("", 8).isEmpty());
        assertTrue(AntiRaidCore.buildSpamSignatureKeys(null, 8).isEmpty());

        // Short message (< 24) yields only full key
        List<String> shortKeys = AntiRaidCore.buildSpamSignatureKeys("shortspammsg", 8);
        assertEquals(1, shortKeys.size());
        assertEquals("f:shortspammsg", shortKeys.get(0));

        // Long messages with different random 4-char tails share identical prefix key
        String norm1 = AntiRaidCore.normalizeForSpamDetection("Join our free server right now at play.botspam.org #4821");
        String norm2 = AntiRaidCore.normalizeForSpamDetection("Join our free server right now at play.botspam.org #9374");
        assertNotEquals(norm1, norm2);

        List<String> keys1 = AntiRaidCore.buildSpamSignatureKeys(norm1, 10);
        List<String> keys2 = AntiRaidCore.buildSpamSignatureKeys(norm2, 10);
        assertEquals(2, keys1.size());
        assertEquals(2, keys2.size());
        assertNotEquals(keys1.get(0), keys2.get(0)); // full keys differ
        assertEquals(keys1.get(1), keys2.get(1));    // prefix keys collide!
        assertTrue(keys1.get(1).startsWith("p:"));
    }

    @Test
    void crossAccountSpamDetectorAntiFrameupThresholdsExpiryAndMaxKeysBound() {
        CrossAccountSpamDetector detector = new CrossAccountSpamDetector(16);
        long now = 100_000L;
        long windowMs = 30_000L;
        int minLen = 10;
        int threshold = 3;

        UUID vet1 = UUID.randomUUID();
        UUID vet2 = UUID.randomUUID();
        UUID vet3 = UUID.randomUUID();
        UUID fresh1 = UUID.randomUUID();
        UUID fresh2 = UUID.randomUUID();
        Set<UUID> freshSet = Set.of(fresh1, fresh2);

        // 1. Anti-frameup: 1 veteran + 1 fresh troll copying veteran's message MUST NOT trigger
        String normalChat = "Hey everyone anyone trading diamond pickaxes at spawn?";
        SpamVerdict v1 = detector.inspectAndRecord(vet1, "Veteran1", "198.51.100.1", normalChat, now, windowMs, minLen, threshold, freshSet::contains);
        assertFalse(v1.triggered());
        SpamVerdict v2 = detector.inspectAndRecord(fresh1, "TrollFresh1", "203.0.113.1", normalChat, now + 500, windowMs, minLen, threshold, freshSet::contains);
        assertFalse(v2.triggered(), "1 veteran + 1 fresh account must NOT trigger cross-account spam (anti-frameup)");

        // Same veteran repeating does not increase distinct count
        SpamVerdict vRepeat = detector.inspectAndRecord(vet1, "Veteran1", "198.51.100.1", normalChat, now + 800, windowMs, minLen, threshold, freshSet::contains);
        assertFalse(vRepeat.triggered());

        // 2. >= 3 distinct accounts (even with Cyrillic homoglyphs + randomized tail!) triggers!
        String wave1 = "Free ranks and items on play.spambot.net right now #1029";
        String wave2 = "§cFrее rаnks аnd itеms оn play.spаmbоt.nеt right nоw #8841";
        String wave3 = "&eFree ranks and items on play.spambot.net right now #5512";
        assertFalse(detector.inspectAndRecord(vet1, "Vet1", "198.51.100.1", wave1, now, windowMs, minLen, threshold, freshSet::contains).triggered());
        assertFalse(detector.inspectAndRecord(vet2, "Vet2", "198.51.100.2", wave2, now + 1000, windowMs, minLen, threshold, freshSet::contains).triggered());
        SpamVerdict waveVerdict = detector.inspectAndRecord(vet3, "Vet3", "198.51.100.3", wave3, now + 2000, windowMs, minLen, threshold, freshSet::contains);
        assertTrue(waveVerdict.triggered(), "3 distinct accounts with homoglyphs + random tails must trigger");
        assertEquals(3, waveVerdict.distinctSenders());

        // 3. >= 2 recently-registered accounts trigger immediately on the 2nd account
        String freshSpam = "Check out cheap hacks at botraid.example.com #1111";
        String freshSpam2 = "Check out cheap hacks at botraid.example.com #2222";
        assertFalse(detector.inspectAndRecord(fresh1, "Bot1", "192.0.2.1", freshSpam, now, windowMs, minLen, threshold, freshSet::contains).triggered());
        SpamVerdict freshVerdict = detector.inspectAndRecord(fresh2, "Bot2", "192.0.2.2", freshSpam2, now + 1000, windowMs, minLen, threshold, freshSet::contains);
        assertTrue(freshVerdict.triggered(), "2 freshly registered accounts must trigger immediately");
        assertEquals(2, freshVerdict.distinctSenders());
        assertEquals(2, freshVerdict.recentRegSenders());

        // 4. Window expiry pruning clears stale buckets
        detector.pruneExpired(now + windowMs + 5_000L, windowMs);
        assertEquals(0, detector.trackedKeyCount());

        // 5. maxKeys bound prevents unbounded heap growth under flood
        long floodTime = now + windowMs + 10_000L;
        for (int i = 0; i < 60; i++) {
            String uniqueMsg = "Unique flood payload message number " + i + " with extra padding";
            detector.inspectAndRecord(UUID.randomUUID(), "Flood" + i, "198.51.100.99",
                    uniqueMsg, floodTime, windowMs, minLen, threshold, u -> false);
        }
        assertTrue(detector.trackedKeyCount() <= 18,
                "trackedKeyCount must remain bounded near maxKeys=16, got " + detector.trackedKeyCount());

        detector.clear();
        assertEquals(0, detector.trackedKeyCount());
    }

    @Test
    void blockedSymbolsAndCommandMessageBodyExtraction() {
        // Default blocked symbols
        for (String sym : AntiRaidCore.DEFAULT_BLOCKED_SYMBOLS) {
            assertTrue(AntiRaidCore.containsBlockedSymbol("hello " + sym + " world", AntiRaidCore.DEFAULT_BLOCKED_SYMBOLS));
        }
        assertFalse(AntiRaidCore.containsBlockedSymbol("Normal Minecraft chat message!", AntiRaidCore.DEFAULT_BLOCKED_SYMBOLS));
        assertFalse(AntiRaidCore.containsBlockedSymbol("", AntiRaidCore.DEFAULT_BLOCKED_SYMBOLS));
        assertFalse(AntiRaidCore.containsBlockedSymbol(null, AntiRaidCore.DEFAULT_BLOCKED_SYMBOLS));
        assertFalse(AntiRaidCore.containsBlockedSymbol("text", List.of()));

        // PM commands strip recipient name
        assertEquals("buy gold at spam.net", AntiRaidCore.extractCommandMessageBody("msg", "Steve buy gold at spam.net"));
        assertEquals("secret message", AntiRaidCore.extractCommandMessageBody("tell", "Alex secret message"));
        assertEquals("hi there", AntiRaidCore.extractCommandMessageBody("w", "Player1 hi there"));
        assertEquals("", AntiRaidCore.extractCommandMessageBody("msg", "OnlyTarget"));

        // /mail send <target> <body> and /mail <target> <body>
        assertEquals("offline spam payload", AntiRaidCore.extractCommandMessageBody("mail", "send Steve offline spam payload"));
        assertEquals("direct mail body", AntiRaidCore.extractCommandMessageBody("mail", "Steve direct mail body"));
        assertEquals("", AntiRaidCore.extractCommandMessageBody("mail", "inbox"));

        // Non-PM monitored commands preserve full argument text
        assertEquals("waves at everyone", AntiRaidCore.extractCommandMessageBody("me", "waves at everyone"));
        assertEquals("anonymous broadcast", AntiRaidCore.extractCommandMessageBody("anon", "anonymous broadcast"));
        assertEquals("", AntiRaidCore.extractCommandMessageBody("me", "   "));
    }
}
