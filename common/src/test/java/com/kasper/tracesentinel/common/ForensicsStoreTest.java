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
                "198.51.100.42",
                24,
                27,
                3,
                14,
                "CI>BR>RG>KP>CE",
                "a1b2c3d4",
                "PACK_FAST_APPLY",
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
                "198.51.100.42", "DE", "Frankfurt", "Hesse", "",
                "AS24940", "Hetzner Online GmbH",
                "static.42.100.51.198.clients.your-server.de",
                NetClass.VPN_HOSTING, false, true, false,
                50.1109, 8.6821, "Europe/Berlin", 3600, 68, "VPN", now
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
            assertEquals("198.51.100.42", loadedA.rttIp());
            assertEquals(24, loadedA.rttMinMs());
            assertEquals(27, loadedA.rttMedMs());
            assertEquals(3, loadedA.rttJitterMs());
            assertEquals(14, loadedA.rttSamples());
            assertEquals("CI>BR>RG>KP>CE", loadedA.handshakeSeq());
            assertEquals("a1b2c3d4", loadedA.handshakeSeqHash());
            assertEquals("PACK_FAST_APPLY", loadedA.loginBotFlags());

            IpUsage usageA = loadedA.ips().get("198.51.100.42");
            assertNotNull(usageA);
            assertEquals(5, usageA.hits());
            assertEquals(earlier, usageA.firstSeen());
            assertEquals(now, usageA.lastSeen());

            // ip_intel (all 19 v1.1.0 columns)
            IpIntelRecord loadedIntel = snap.ipIntel().get("198.51.100.42");
            assertNotNull(loadedIntel);
            assertEquals("DE", loadedIntel.country());
            assertEquals("Frankfurt", loadedIntel.city());
            assertEquals("Hesse", loadedIntel.region());
            assertEquals("", loadedIntel.rdnsCity());
            assertEquals("AS24940", loadedIntel.asn());
            assertEquals(NetClass.VPN_HOSTING, loadedIntel.netClass());
            assertTrue(loadedIntel.hosting());
            assertEquals(50.1109, loadedIntel.lat(), 1e-4);
            assertEquals(8.6821, loadedIntel.lon(), 1e-4);
            assertEquals("Europe/Berlin", loadedIntel.timezone());
            assertEquals(3600, loadedIntel.utcOffsetSec());
            assertEquals(68, loadedIntel.riskScore());
            assertEquals("VPN", loadedIntel.proxyType());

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
    void migratesRealV100SqliteDatabaseToV110WithoutDataLossAndBackfillsRdnsCity(@TempDir Path tempDir) throws Exception {
        Path dbPath = tempDir.resolve("forensics.db");
        UUID legacyUuid = UUID.fromString("44444444-4444-4444-8444-444444444444");
        long ts = 1_750_000_000_000L;

        // 1. Construct an authentic v1.0.0 SQLite database (old 43-column profiles & 11-column ip_intel)
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + dbPath.toAbsolutePath());
             Statement st = c.createStatement()) {
            st.execute("""
                    CREATE TABLE profiles (
                        uuid TEXT PRIMARY KEY,
                        last_name TEXT NOT NULL DEFAULT '',
                        names_csv TEXT NOT NULL DEFAULT '',
                        first_seen INTEGER NOT NULL DEFAULT 0,
                        last_seen INTEGER NOT NULL DEFAULT 0,
                        joins INTEGER NOT NULL DEFAULT 0,
                        account_created_at INTEGER NOT NULL DEFAULT 0,
                        last_ip TEXT NOT NULL DEFAULT '',
                        brand TEXT NOT NULL DEFAULT '',
                        brand_spoofed INTEGER NOT NULL DEFAULT 0,
                        proto INTEGER NOT NULL DEFAULT 0,
                        hostname_raw TEXT NOT NULL DEFAULT '',
                        hostname_norm TEXT NOT NULL DEFAULT '',
                        session_mods_csv TEXT NOT NULL DEFAULT '',
                        lifetime_mods_csv TEXT NOT NULL DEFAULT '',
                        locale TEXT NOT NULL DEFAULT '',
                        view_distance INTEGER NOT NULL DEFAULT 0,
                        skin_parts INTEGER NOT NULL DEFAULT -1,
                        main_hand TEXT NOT NULL DEFAULT '',
                        particle_vis TEXT NOT NULL DEFAULT '',
                        chat_vis TEXT NOT NULL DEFAULT '',
                        chat_colors INTEGER NOT NULL DEFAULT 1,
                        text_filtering INTEGER NOT NULL DEFAULT 0,
                        allows_listing INTEGER NOT NULL DEFAULT 1,
                        sens_mode_pct INTEGER NOT NULL DEFAULT -1,
                        sens_raw REAL NOT NULL DEFAULT -1.0,
                        sens_conf REAL NOT NULL DEFAULT 0.0,
                        sens_samples INTEGER NOT NULL DEFAULT 0,
                        sens_history_csv TEXT NOT NULL DEFAULT '',
                        first_pack_dl_ms INTEGER NOT NULL DEFAULT -1,
                        first_pack_sha1 TEXT NOT NULL DEFAULT '',
                        first_pack_cached_tier TEXT NOT NULL DEFAULT '',
                        pack_accept_ms INTEGER NOT NULL DEFAULT -1,
                        pack_download_ms INTEGER NOT NULL DEFAULT -1,
                        pack_apply_ms INTEGER NOT NULL DEFAULT -1,
                        last_pack_ms INTEGER NOT NULL DEFAULT -1,
                        min_pack_ms INTEGER NOT NULL DEFAULT -1,
                        voice_installed INTEGER NOT NULL DEFAULT 0,
                        voice_connected INTEGER NOT NULL DEFAULT 0,
                        voice_disabled INTEGER NOT NULL DEFAULT 0,
                        login_start_uuid TEXT NOT NULL DEFAULT '',
                        active_hours_csv TEXT NOT NULL DEFAULT '',
                        fingerprint_hash TEXT NOT NULL DEFAULT ''
                    )
                    """);
            st.execute("""
                    CREATE TABLE ip_intel (
                        ip TEXT PRIMARY KEY,
                        country TEXT NOT NULL DEFAULT '',
                        city TEXT NOT NULL DEFAULT '',
                        asn TEXT NOT NULL DEFAULT '',
                        org TEXT NOT NULL DEFAULT '',
                        rdns TEXT NOT NULL DEFAULT '',
                        net_class TEXT NOT NULL DEFAULT 'UNKNOWN',
                        is_proxy INTEGER NOT NULL DEFAULT 0,
                        is_hosting INTEGER NOT NULL DEFAULT 0,
                        is_mobile INTEGER NOT NULL DEFAULT 0,
                        fetched_at INTEGER NOT NULL DEFAULT 0
                    )
                    """);
            st.execute(
                    "INSERT INTO profiles (uuid, last_name, names_csv, first_seen, last_seen, joins, last_ip, brand, proto, sens_mode_pct) "
                            + "VALUES ('" + legacyUuid + "', 'LegacyPlayer', 'LegacyPlayer', " + ts + ", " + ts + ", 7, '95.165.44.2', 'fabric', 765, 84)"
            );
            st.execute(
                    "INSERT INTO ip_intel (ip, country, city, asn, org, rdns, net_class, is_proxy, is_hosting, is_mobile, fetched_at) "
                            + "VALUES ('95.165.44.2', 'RU', 'Moscow', 'AS12389', 'PJSC Rostelecom', "
                            + "'95-165-44-2-ekb01.broadband.rostelecom.ru', 'RESIDENTIAL_DYNAMIC', 0, 0, 0, " + ts + ")"
            );
            st.execute(
                    "INSERT INTO ip_intel (ip, country, city, asn, org, rdns, net_class, is_proxy, is_hosting, is_mobile, fetched_at) "
                            + "VALUES ('91.64.10.2', 'DE', 'Berlin', 'AS3209', 'Vodafone GmbH', "
                            + "'dsl-fra02.vodafone.de', 'RESIDENTIAL_DYNAMIC', 0, 0, 0, " + ts + ")"
            );
        }

        // 2. Open with v1.1.0 ForensicsStore -> auto-migrates + retroactively backfills rdns_city
        ForensicsStore migrated = new ForensicsStore(tempDir, quietLogger());
        try {
            LoadedSnapshot snap = migrated.openAndLoad();
            assertTrue(migrated.isAvailable());

            // Existing v1.0.0 profile row preserved completely with safe v1.1.0 defaults
            LoadedProfileRow p = snap.profiles().get(legacyUuid);
            assertNotNull(p, "Legacy v1.0.0 profile must survive migration");
            assertEquals("LegacyPlayer", p.lastName());
            assertEquals(7, p.joins());
            assertEquals(84, p.sensModePct());
            assertEquals("", p.rttIp());
            assertEquals(-1, p.rttMinMs());
            assertEquals("", p.handshakeSeq());

            // Retroactive rdns_city backfill populated for both CIS and EU residential rDNS rows
            IpIntelRecord ruIntel = snap.ipIntel().get("95.165.44.2");
            assertNotNull(ruIntel);
            assertEquals("Yekaterinburg", ruIntel.rdnsCity());
            assertEquals("Yekaterinburg", ruIntel.effectiveCity());
            assertEquals(com.kasper.tracesentinel.common.ip.IpIntelClassifier.UNKNOWN_UTC_OFFSET, ruIntel.utcOffsetSec());
            assertEquals(-1, ruIntel.riskScore());

            IpIntelRecord deIntel = snap.ipIntel().get("91.64.10.2");
            assertNotNull(deIntel);
            assertEquals("Frankfurt", deIntel.rdnsCity());
            assertEquals("Frankfurt", deIntel.effectiveCity());

            migrated.flushSync();
        } finally {
            migrated.shutdown();
        }

        // 3. Verify PRAGMA table_info has all 16 newly migrated columns and persisted rdns_city
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + dbPath.toAbsolutePath());
             Statement st = c.createStatement()) {
            java.util.Set<String> profCols = new java.util.HashSet<>();
            try (ResultSet rs = st.executeQuery("PRAGMA table_info(profiles)")) {
                while (rs.next()) {
                    profCols.add(rs.getString("name"));
                }
            }
            for (String expected : List.of("rtt_ip", "rtt_min_ms", "rtt_med_ms", "rtt_jitter_ms",
                    "rtt_samples", "handshake_seq", "handshake_seq_hash", "login_bot_flags")) {
                assertTrue(profCols.contains(expected), "Migrated profiles missing column: " + expected);
            }

            java.util.Set<String> ipCols = new java.util.HashSet<>();
            try (ResultSet rs = st.executeQuery("PRAGMA table_info(ip_intel)")) {
                while (rs.next()) {
                    ipCols.add(rs.getString("name"));
                }
            }
            for (String expected : List.of("region", "rdns_city", "lat", "lon",
                    "tz_name", "utc_offset_sec", "risk_score", "proxy_type")) {
                assertTrue(ipCols.contains(expected), "Migrated ip_intel missing column: " + expected);
            }

            try (ResultSet rs = st.executeQuery("SELECT rdns_city FROM ip_intel WHERE ip='95.165.44.2'")) {
                assertTrue(rs.next());
                assertEquals("Yekaterinburg", rs.getString(1), "Backfilled rdns_city must be persisted to SQLite");
            }
        }

        // 4. Second reopen verifies migration is 100% idempotent
        ForensicsStore secondOpen = new ForensicsStore(tempDir, quietLogger());
        try {
            LoadedSnapshot snap2 = secondOpen.openAndLoad();
            assertTrue(secondOpen.isAvailable());
            assertEquals(1, snap2.profiles().size());
            assertEquals("Yekaterinburg", snap2.ipIntel().get("95.165.44.2").rdnsCity());
            assertEquals("Frankfurt", snap2.ipIntel().get("91.64.10.2").rdnsCity());
        } finally {
            secondOpen.shutdown();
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
