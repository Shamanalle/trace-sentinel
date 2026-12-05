package com.kasper.tracesentinel.common;

import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.IpUsage;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.PairTemporalStats;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.StaffRelation;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.IpIntelRecord;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.NetClass;
import com.kasper.tracesentinel.common.storage.ForensicsStore;
import com.kasper.tracesentinel.common.storage.ForensicsStore.LoadedProfileRow;
import com.kasper.tracesentinel.common.storage.ForensicsStore.LoadedSnapshot;
import com.kasper.tracesentinel.common.storage.ForensicsStore.LoadedStaffLink;
import com.kasper.tracesentinel.common.storage.ForensicsStore.LoadedWatchRule;
import com.kasper.tracesentinel.common.storage.ForensicsStore.SessionRecord;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class ForensicsStoreTest {

    private static Logger quietLogger() {
        Logger log = Logger.getLogger("TraceSentinelTest-" + UUID.randomUUID());
        log.setLevel(Level.OFF);
        log.setUseParentHandlers(false);
        return log;
    }

    @Test
    void fullSqliteWalPersistenceRoundTripAcrossReopen(@TempDir Path tempDir) throws Exception {
        UUID uuidA = UUID.fromString("11111111-1111-4111-8111-111111111111");
        UUID uuidB = UUID.fromString("22222222-2222-4222-8222-222222222222");
        long now = System.currentTimeMillis();
        long earlier = now - 600_000L;

        int[] activeHours = new int[24];
        activeHours[19] = 12;
        activeHours[20] = 24;
        activeHours[21] = 18;

        LoadedProfileRow rowA = new LoadedProfileRow(
                uuidA,
                "AliceMain",
                List.of("AliceMain", "AliceOld"),
                earlier,
                now,
                14,
                earlier - 86_400_000L,
                "198.51.100.42",
                "fabric",
                true,
                765,
                "play.example.org:25565",
                "play.example.org",
                Set.of("litematica", "tweakeroo"),
                Set.of("litematica", "tweakeroo", "sodium"),
                "en_gb",
                16,
                0x5D,
                "LEFT",
                "DECREASED",
                "SYSTEM",
                false,
                true,
                false,
                73,
                73.0,
                0.96,
                100,
                new int[]{73, 73, 74, 73},
                85L,
                "deadbeef0123456789",
                "STRONG",
                120L,
                85L,
                210L,
                310L,
                85L,
                true,
                true,
                false,
                "33333333-3333-4333-8333-333333333333",
                activeHours,
                "fp_hash_alice_01",
                Map.of()
        );

        LoadedProfileRow rowB = new LoadedProfileRow(
                uuidB,
                "AliceAlt",
                List.of("AliceAlt"),
                earlier + 10_000L,
                now - 5_000L,
                3,
                earlier,
                "2001:db8:abcd:1::42",
                "vanilla",
                false,
                765,
                "play.example.org:25565",
                "play.example.org",
                Set.of(),
                Set.of(),
                "ru_ru",
                12,
                0x7F,
                "RIGHT",
                "ALL",
                "FULL",
                true,
                false,
                true,
                100,
                100.0,
                0.99,
                100,
                new int[]{100},
                -1L,
                "",
                "",
                -1L,
                -1L,
                -1L,
                -1L,
                -1L,
                false,
                false,
                false,
                "",
                new int[24],
                "fp_hash_alt_02",
                Map.of()
        );

        IpIntelRecord intelRec = new IpIntelRecord(
                "198.51.100.42", "DE", "Frankfurt", "AS24940", "Hetzner Online GmbH",
                "static.42.100.51.198.clients.your-server.de",
                NetClass.VPN_HOSTING, false, true, false, now
        );

        SessionRecord s1 = new SessionRecord(
                0L, uuidA, "198.51.100.42", earlier, earlier + 120_000L, 115,
                "fabric", 765, "play.example.org:25565", Set.of("litematica", "tweakeroo"), 73, 85L
        );
        SessionRecord s2 = new SessionRecord(
                0L, uuidA, "198.51.100.42", now - 60_000L, now, 58,
                "fabric", 765, "play.example.org:25565", Set.of("litematica"), 73, 140L
        );

        LoadedStaffLink staffLink = new LoadedStaffLink(
                uuidA, uuidB, StaffRelation.SAME_PERSON, "Admitted in ticket", "AdminOp", now
        );
        LoadedWatchRule keepRule = new LoadedWatchRule("ip:198.51.100.42", "MUTE", "Known evader", "AdminOp", now);
        LoadedWatchRule deleteRule = new LoadedWatchRule("nick:tempbot", "KICK", "Expired rule", "AdminOp", now);

        ForensicsStore store = new ForensicsStore(tempDir, quietLogger());
        try {
            LoadedSnapshot initial = store.openAndLoad();
            assertTrue(store.isAvailable(), "SQLite store must open cleanly");
            assertTrue(initial.profiles().isEmpty());
            assertTrue(Files.isRegularFile(store.getDatabasePath()));

            // Verify SQLite WAL mode is enabled on forensics.db
            try (Connection probe = DriverManager.getConnection("jdbc:sqlite:" + store.getDatabasePath().toAbsolutePath());
                 Statement st = probe.createStatement();
                 ResultSet rs = st.executeQuery("PRAGMA journal_mode")) {
                assertTrue(rs.next());
                assertEquals("wal", rs.getString(1).toLowerCase());
            }

            // Persist all tables asynchronously
            store.saveProfileAsync(rowA);
            store.saveProfileAsync(rowB);
            store.saveProfileIpAsync(uuidA, "198.51.100.42", earlier, now, 5);
            store.saveProfileIpAsync(uuidB, "2001:db8:abcd:1::42", earlier, now, 2);
            store.saveIpIntelAsync(intelRec);
            store.insertSessionAsync(s1);
            store.insertSessionAsync(s2);
            store.saveCoOnlinePairAsync(uuidA, uuidB, 145L, 4, now);
            store.saveHandoffPairAsync(uuidA, uuidB, 3, 2, 18_500L, now);
            store.saveStaffLinkAsync(staffLink);
            store.saveWatchRuleAsync(keepRule);
            store.saveWatchRuleAsync(deleteRule);
            store.deleteWatchRuleAsync(deleteRule.key());

            store.flushSync();

            // Query sessions prior to shutdown
            List<SessionRecord> sessionsBefore = store.queryRecentSessionsSync(uuidA, 10);
            assertEquals(2, sessionsBefore.size());
            assertEquals(now - 60_000L, sessionsBefore.get(0).joinTs(), "Most recent session must be first");
            assertEquals(73, sessionsBefore.get(0).sensPct());
            assertEquals(Set.of("litematica", "tweakeroo"), sessionsBefore.get(1).modNamespaces());
        } finally {
            store.shutdown();
        }
        assertFalse(store.isAvailable());

        // Reopen fresh instance and verify 100% persistence across every table
        ForensicsStore reopened = new ForensicsStore(tempDir, quietLogger());
        try {
            LoadedSnapshot snap = reopened.openAndLoad();
            assertTrue(reopened.isAvailable());

            // profiles + profile_ips
            assertEquals(2, snap.profiles().size());
            LoadedProfileRow loadedA = snap.profiles().get(uuidA);
            assertNotNull(loadedA);
            assertEquals("AliceMain", loadedA.lastName());
            assertEquals(List.of("AliceMain", "AliceOld"), loadedA.names());
            assertEquals("fabric", loadedA.brand());
            assertTrue(loadedA.brandSpoofed());
            assertEquals(Set.of("litematica", "tweakeroo"), loadedA.sessionMods());
            assertEquals(Set.of("litematica", "tweakeroo", "sodium"), loadedA.lifetimeMods());
            assertEquals("en_gb", loadedA.locale());
            assertEquals(16, loadedA.viewDistance());
            assertEquals(0x5D, loadedA.skinParts());
            assertEquals("LEFT", loadedA.mainHand());
            assertFalse(loadedA.chatColors());
            assertTrue(loadedA.textFiltering());
            assertFalse(loadedA.allowsListing());
            assertEquals(73, loadedA.sensModePct());
            assertArrayEquals(new int[]{73, 73, 74, 73}, loadedA.sensHistory());
            assertEquals("STRONG", loadedA.firstPackCachedTier());
            assertTrue(loadedA.voiceInstalled());
            assertTrue(loadedA.voiceConnected());
            assertEquals("33333333-3333-4333-8333-333333333333", loadedA.loginStartUuid());
            assertArrayEquals(activeHours, loadedA.activeHours());
            assertEquals("fp_hash_alice_01", loadedA.fingerprintHash());

            IpUsage usageA = loadedA.ips().get("198.51.100.42");
            assertNotNull(usageA);
            assertEquals(5, usageA.hits());
            assertEquals(earlier, usageA.firstSeen());
            assertEquals(now, usageA.lastSeen());

            // ip_intel
            IpIntelRecord loadedIntel = snap.ipIntel().get("198.51.100.42");
            assertNotNull(loadedIntel);
            assertEquals("DE", loadedIntel.country());
            assertEquals("Frankfurt", loadedIntel.city());
            assertEquals("AS24940", loadedIntel.asn());
            assertEquals(NetClass.VPN_HOSTING, loadedIntel.netClass());
            assertTrue(loadedIntel.hosting());

            // co_online_pairs + handoff_pairs merged into temporalPairs
            String pk = ForensicsStore.pairKey(uuidA, uuidB);
            PairTemporalStats temp = snap.temporalPairs().get(pk);
            assertNotNull(temp);
            assertEquals(145L, temp.activeCoOnlineSec());
            assertEquals(4, temp.coOnlineEpisodes());
            assertEquals(3, temp.handoffCount());
            assertEquals(2, temp.fastHandoffCount());
            assertEquals(18_500L, temp.minHandoffGapMs());

            // staff_links
            LoadedStaffLink loadedLink = snap.staffLinks().get(pk);
            assertNotNull(loadedLink);
            assertEquals(StaffRelation.SAME_PERSON, loadedLink.relation());
            assertEquals("Admitted in ticket", loadedLink.reason());
            assertEquals("AdminOp", loadedLink.addedBy());

            // watchlist (kept rule present, deleted rule absent)
            assertEquals(1, snap.watchlist().size());
            assertTrue(snap.watchlist().containsKey("ip:198.51.100.42"));
            assertFalse(snap.watchlist().containsKey("nick:tempbot"));
            assertEquals("MUTE", snap.watchlist().get("ip:198.51.100.42").action());

            // recentUuids ordered by last_seen DESC
            assertEquals(List.of(uuidA, uuidB), snap.recentUuids());

            // profile_sessions persist after reopen
            List<SessionRecord> sessionsAfter = reopened.queryRecentSessionsSync(uuidA, 10);
            assertEquals(2, sessionsAfter.size());
            assertEquals(2, reopened.queryRecentSessionsSync(null, 10).size());

            // Verify deleteStaffLinkAsync works too
            reopened.deleteStaffLinkAsync(uuidB, uuidA); // reverse order tests orderedPair normalization
            reopened.flushSync();
        } finally {
            reopened.shutdown();
        }

        ForensicsStore verifyDelete = new ForensicsStore(tempDir, quietLogger());
        try {
            LoadedSnapshot snap3 = verifyDelete.openAndLoad();
            assertTrue(snap3.staffLinks().isEmpty());
        } finally {
            verifyDelete.shutdown();
        }
    }

    @Test
    void forensicsLogAsyncAppendAndTailReadRoundTrip(@TempDir Path tempDir) throws Exception {
        ForensicsStore store = new ForensicsStore(tempDir, quietLogger());
        try {
            for (int i = 1; i <= 15; i++) {
                store.appendLogAsync(String.format("EVENT-%02d player=Tester%d score=%d", i, i, i * 5));
            }
            store.flushSync();

            assertTrue(Files.isRegularFile(store.getLogPath()));

            List<String> asyncTail = store.readLogTailAsync(5).get(5, TimeUnit.SECONDS);
            assertEquals(5, asyncTail.size());
            assertTrue(asyncTail.get(0).contains("EVENT-11"));
            assertTrue(asyncTail.get(4).contains("EVENT-15"));

            List<String> syncTail = ForensicsStore.readTailSync(store.getLogPath(), 3);
            assertEquals(3, syncTail.size());
            assertTrue(syncTail.get(0).contains("EVENT-13"));
            assertTrue(syncTail.get(2).contains("EVENT-15"));

            assertTrue(ForensicsStore.readTailSync((Path) null, 5).isEmpty());
            assertTrue(ForensicsStore.readTailSync(tempDir.resolve("missing.log"), 5).isEmpty());
        } finally {
            store.shutdown();
        }
    }
}
