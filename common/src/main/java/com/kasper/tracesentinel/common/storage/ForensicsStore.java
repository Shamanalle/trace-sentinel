package com.kasper.tracesentinel.common.storage;

import com.kasper.tracesentinel.common.biometrics.MouseSensitivityAnalyzer;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;
import java.util.stream.Stream;

/**
 * Persistent local SQLite (WAL) forensic store plus rotating {@code forensics.log}
 * with bounded asynchronous {@link RandomAccessFile} tail reads.
 *
 * <p>Guarantees zero main-thread or Netty blocking by funneling all database writes
 * and session queries through a dedicated single writer thread ({@code TraceSentinel-ForensicsDb})
 * backed by a bounded {@link ArrayBlockingQueue}.
 */
public final class ForensicsStore {

    private static final long MAX_LOG_BYTES = 5L * 1024L * 1024L; // 5 MB
    private static final int MAX_LOG_ARCHIVES = 3;
    private static final long SESSION_RETENTION_MS = 90L * 24L * 3_600_000L;
    private static final int MAX_DB_QUEUE = 2048;
    private static final int MAX_LOG_QUEUE = 2048;

    /** Session entry persisted in {@code profile_sessions}. */
    public record SessionRecord(
            long id,
            UUID uuid,
            String ip,
            long joinTs,
            long quitTs,
            int activeSec,
            String brand,
            int proto,
            String hostnameRaw,
            Set<String> modNamespaces,
            int sensPct,
            long packDlMs
    ) {
        public SessionRecord {
            ip = nz(ip);
            brand = nz(brand);
            hostnameRaw = nz(hostnameRaw);
            modNamespaces = modNamespaces == null ? Set.of() : modNamespaces;
        }
    }

    /** Full profile row loaded from or written to {@code profiles}. */
    public record LoadedProfileRow(
            UUID uuid,
            String lastName,
            List<String> names,
            long firstSeen,
            long lastSeen,
            int joins,
            long accountCreatedAt,
            String lastIp,
            String brand,
            boolean brandSpoofed,
            int proto,
            String hostnameRaw,
            String hostnameNorm,
            Set<String> sessionMods,
            Set<String> lifetimeMods,
            String locale,
            int viewDistance,
            int skinParts,
            String mainHand,
            String particleVis,
            String chatVis,
            boolean chatColors,
            boolean textFiltering,
            boolean allowsListing,
            int sensModePct,
            double sensRaw,
            double sensConf,
            int sensSamples,
            int[] sensHistory,
            long firstPackDlMs,
            String firstPackSha1,
            String firstPackCachedTier,
            long packAcceptMs,
            long packDownloadMs,
            long packApplyMs,
            long lastPackMs,
            long minPackMs,
            boolean voiceInstalled,
            boolean voiceConnected,
            boolean voiceDisabled,
            String loginStartUuid,
            int[] activeHours,
            String fingerprintHash,
            String rttIp,
            int rttMinMs,
            int rttMedMs,
            int rttJitterMs,
            int rttSamples,
            String handshakeSeq,
            String handshakeSeqHash,
            String loginBotFlags,
            Map<String, AltCorrelationEngine.IpUsage> ips
    ) {
        public LoadedProfileRow {
            lastName = nz(lastName);
            names = names == null ? List.of() : names;
            lastIp = nz(lastIp);
            brand = nz(brand);
            hostnameRaw = nz(hostnameRaw);
            hostnameNorm = nz(hostnameNorm);
            sessionMods = sessionMods == null ? Set.of() : sessionMods;
            lifetimeMods = lifetimeMods == null ? Set.of() : lifetimeMods;
            locale = nz(locale);
            mainHand = nz(mainHand);
            particleVis = nz(particleVis);
            chatVis = nz(chatVis);
            sensHistory = sensHistory == null ? new int[0] : sensHistory;
            firstPackSha1 = nz(firstPackSha1);
            firstPackCachedTier = nz(firstPackCachedTier);
            loginStartUuid = nz(loginStartUuid);
            activeHours = activeHours == null ? new int[24] : activeHours;
            fingerprintHash = nz(fingerprintHash);
            rttIp = nz(rttIp);
            handshakeSeq = nz(handshakeSeq);
            handshakeSeqHash = nz(handshakeSeqHash);
            loginBotFlags = nz(loginBotFlags);
            ips = ips == null ? Map.of() : ips;
        }

        /** Backward-compatible v1.0.0 44-argument constructor. */
        public LoadedProfileRow(
                UUID uuid,
                String lastName,
                List<String> names,
                long firstSeen,
                long lastSeen,
                int joins,
                long accountCreatedAt,
                String lastIp,
                String brand,
                boolean brandSpoofed,
                int proto,
                String hostnameRaw,
                String hostnameNorm,
                Set<String> sessionMods,
                Set<String> lifetimeMods,
                String locale,
                int viewDistance,
                int skinParts,
                String mainHand,
                String particleVis,
                String chatVis,
                boolean chatColors,
                boolean textFiltering,
                boolean allowsListing,
                int sensModePct,
                double sensRaw,
                double sensConf,
                int sensSamples,
                int[] sensHistory,
                long firstPackDlMs,
                String firstPackSha1,
                String firstPackCachedTier,
                long packAcceptMs,
                long packDownloadMs,
                long packApplyMs,
                long lastPackMs,
                long minPackMs,
                boolean voiceInstalled,
                boolean voiceConnected,
                boolean voiceDisabled,
                String loginStartUuid,
                int[] activeHours,
                String fingerprintHash,
                Map<String, AltCorrelationEngine.IpUsage> ips
        ) {
            this(
                    uuid, lastName, names, firstSeen, lastSeen, joins, accountCreatedAt,
                    lastIp, brand, brandSpoofed, proto, hostnameRaw, hostnameNorm,
                    sessionMods, lifetimeMods, locale, viewDistance, skinParts,
                    mainHand, particleVis, chatVis, chatColors, textFiltering, allowsListing,
                    sensModePct, sensRaw, sensConf, sensSamples, sensHistory,
                    firstPackDlMs, firstPackSha1, firstPackCachedTier,
                    packAcceptMs, packDownloadMs, packApplyMs, lastPackMs, minPackMs,
                    voiceInstalled, voiceConnected, voiceDisabled, loginStartUuid,
                    activeHours, fingerprintHash,
                    "", -1, -1, -1, 0, "", "", "",
                    ips
            );
        }
    }

    public record LoadedWatchRule(
            String key,
            String action,
            String reason,
            String addedBy,
            long addedAt
    ) {
        public LoadedWatchRule {
            key = nz(key).trim().toLowerCase(Locale.ROOT);
            action = nz(action).trim().toUpperCase(Locale.ROOT);
            reason = nz(reason);
            addedBy = nz(addedBy);
        }
    }

    public record LoadedStaffLink(
            UUID uuidA,
            UUID uuidB,
            AltCorrelationEngine.StaffRelation relation,
            String reason,
            String addedBy,
            long addedAt
    ) {
        public LoadedStaffLink {
            relation = relation == null ? AltCorrelationEngine.StaffRelation.NONE : relation;
            reason = nz(reason);
            addedBy = nz(addedBy);
        }
    }

    public record LoadedSnapshot(
            Map<UUID, LoadedProfileRow> profiles,
            Map<String, IpIntelClassifier.IpIntelRecord> ipIntel,
            Map<String, LoadedWatchRule> watchlist,
            Map<String, AltCorrelationEngine.PairTemporalStats> temporalPairs,
            Map<String, LoadedStaffLink> staffLinks,
            List<UUID> recentUuids
    ) {
    }

    private final Path dataFolder;
    private final Path dbPath;
    private final Path forensicsLogPath;
    private final Logger logger;
    private final ClassLoader fallbackDriverLoader;
    private final DateTimeFormatter logFormatter;

    private final ExecutorService dbExecutor = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(MAX_DB_QUEUE),
            r -> {
                Thread th = new Thread(r, "TraceSentinel-ForensicsDb");
                th.setDaemon(true);
                return th;
            },
            new ThreadPoolExecutor.DiscardPolicy()
    );
    private final ExecutorService logExecutor = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(MAX_LOG_QUEUE),
            r -> {
                Thread th = new Thread(r, "TraceSentinel-ForensicsLog");
                th.setDaemon(true);
                return th;
            },
            new ThreadPoolExecutor.AbortPolicy()
    );

    private URLClassLoader sqliteClassLoader;
    private Connection conn;
    private volatile boolean available = false;
    private volatile boolean shuttingDown = false;

    public ForensicsStore(Path dataFolder, Logger logger) {
        this(dataFolder, logger, null, ZoneId.systemDefault());
    }

    public ForensicsStore(Path dataFolder, Logger logger, ClassLoader fallbackDriverLoader, ZoneId logZone) {
        this.dataFolder = Objects.requireNonNull(dataFolder, "dataFolder");
        this.dbPath = dataFolder.resolve("forensics.db");
        this.forensicsLogPath = dataFolder.resolve("forensics.log");
        this.logger = logger != null ? logger : Logger.getLogger("TraceSentinel");
        this.fallbackDriverLoader = fallbackDriverLoader;
        ZoneId effectiveZone = logZone != null ? logZone : ZoneId.systemDefault();
        this.logFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(effectiveZone);
    }

    public boolean isAvailable() {
        return available;
    }

    public Path getDatabasePath() {
        return dbPath;
    }

    public Path getLogPath() {
        return forensicsLogPath;
    }

    /**
     * Initializes SQLite WAL mode, creates schema tables and indexes, prunes expired sessions,
     * and loads the full forensic snapshot into memory.
     */
    public LoadedSnapshot openAndLoad() {
        try {
            Files.createDirectories(dataFolder);
            Driver drv = resolveSqliteDriver();
            if (drv == null) {
                logger.warning("[TraceSentinel] SQLite JDBC driver not found! Running in memory-only mode.");
                return emptySnapshot();
            }
            Properties props = new Properties();
            this.conn = drv.connect("jdbc:sqlite:" + dbPath.toAbsolutePath(), props);
            if (this.conn == null) {
                logger.warning("[TraceSentinel] Failed to open forensics.db.");
                return emptySnapshot();
            }
            initPragmasAndSchema(this.conn);
            this.available = true;
            pruneOldSessions(this.conn);
            return readFullSnapshot(this.conn);
        } catch (Throwable ex) {
            logger.warning("[TraceSentinel] Failed to initialize forensics.db: " + ex.getMessage());
            return emptySnapshot();
        }
    }

    private static LoadedSnapshot emptySnapshot() {
        return new LoadedSnapshot(Map.of(), Map.of(), Map.of(), Map.of(), Map.of(), List.of());
    }

    private Driver resolveSqliteDriver() {
        for (ClassLoader cl : Arrays.asList(
                getClass().getClassLoader(),
                Thread.currentThread().getContextClassLoader(),
                fallbackDriverLoader)) {
            if (cl == null) {
                continue;
            }
            Driver d = tryInstantiateDriver("org.sqlite.JDBC", cl);
            if (d != null) {
                return d;
            }
        }
        // Fallback dynamic scan for Paper's libraries/org/xerial/sqlite-jdbc directory
        Path libRoot = Path.of("libraries", "org", "xerial", "sqlite-jdbc");
        if (Files.isDirectory(libRoot)) {
            try (Stream<Path> walk = Files.walk(libRoot, 3)) {
                List<URL> urls = new ArrayList<>();
                walk.filter(p -> Files.isRegularFile(p) && p.getFileName().toString().endsWith(".jar"))
                        .forEach(p -> {
                            try {
                                urls.add(p.toUri().toURL());
                            } catch (Exception ignored) {
                            }
                        });
                if (!urls.isEmpty()) {
                    this.sqliteClassLoader = new URLClassLoader(urls.toArray(new URL[0]), getClass().getClassLoader());
                    Driver d = tryInstantiateDriver("org.sqlite.JDBC", this.sqliteClassLoader);
                    if (d != null) {
                        return d;
                    }
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static Driver tryInstantiateDriver(String className, ClassLoader cl) {
        try {
            Class<?> cls = Class.forName(className, true, cl);
            Object obj = cls.getDeclaredConstructor().newInstance();
            return obj instanceof Driver d ? d : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private void initPragmasAndSchema(Connection c) throws SQLException {
        try (Statement st = c.createStatement()) {
            st.execute("PRAGMA journal_mode=WAL");
            st.execute("PRAGMA synchronous=NORMAL");
            st.execute("PRAGMA busy_timeout=5000");
            st.execute("PRAGMA temp_store=MEMORY");
            st.execute("PRAGMA foreign_keys=ON");

            st.execute("""
                    CREATE TABLE IF NOT EXISTS profiles (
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
                        fingerprint_hash TEXT NOT NULL DEFAULT '',
                        rtt_ip TEXT NOT NULL DEFAULT '',
                        rtt_min_ms INTEGER NOT NULL DEFAULT -1,
                        rtt_med_ms INTEGER NOT NULL DEFAULT -1,
                        rtt_jitter_ms INTEGER NOT NULL DEFAULT -1,
                        rtt_samples INTEGER NOT NULL DEFAULT 0,
                        handshake_seq TEXT NOT NULL DEFAULT '',
                        handshake_seq_hash TEXT NOT NULL DEFAULT '',
                        login_bot_flags TEXT NOT NULL DEFAULT ''
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS profile_ips (
                        uuid TEXT NOT NULL,
                        ip TEXT NOT NULL,
                        subnet24 TEXT NOT NULL DEFAULT '',
                        subnet20 TEXT NOT NULL DEFAULT '',
                        subnet64 TEXT NOT NULL DEFAULT '',
                        first_seen INTEGER NOT NULL DEFAULT 0,
                        last_seen INTEGER NOT NULL DEFAULT 0,
                        hits INTEGER NOT NULL DEFAULT 1,
                        PRIMARY KEY (uuid, ip)
                    )
                    """);
            st.execute("CREATE INDEX IF NOT EXISTS idx_profile_ips_ip ON profile_ips(ip)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_profile_ips_s24 ON profile_ips(subnet24)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_profile_ips_s64 ON profile_ips(subnet64)");

            st.execute("""
                    CREATE TABLE IF NOT EXISTS ip_intel (
                        ip TEXT PRIMARY KEY,
                        country TEXT NOT NULL DEFAULT '',
                        city TEXT NOT NULL DEFAULT '',
                        region TEXT NOT NULL DEFAULT '',
                        rdns_city TEXT NOT NULL DEFAULT '',
                        asn TEXT NOT NULL DEFAULT '',
                        org TEXT NOT NULL DEFAULT '',
                        rdns TEXT NOT NULL DEFAULT '',
                        net_class TEXT NOT NULL DEFAULT 'UNKNOWN',
                        is_proxy INTEGER NOT NULL DEFAULT 0,
                        is_hosting INTEGER NOT NULL DEFAULT 0,
                        is_mobile INTEGER NOT NULL DEFAULT 0,
                        lat REAL NOT NULL DEFAULT 0.0,
                        lon REAL NOT NULL DEFAULT 0.0,
                        tz_name TEXT NOT NULL DEFAULT '',
                        utc_offset_sec INTEGER NOT NULL DEFAULT 99999,
                        risk_score INTEGER NOT NULL DEFAULT -1,
                        proxy_type TEXT NOT NULL DEFAULT '',
                        fetched_at INTEGER NOT NULL DEFAULT 0
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS profile_sessions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        uuid TEXT NOT NULL,
                        ip TEXT NOT NULL DEFAULT '',
                        join_ts INTEGER NOT NULL,
                        quit_ts INTEGER NOT NULL DEFAULT 0,
                        active_sec INTEGER NOT NULL DEFAULT 0,
                        brand TEXT NOT NULL DEFAULT '',
                        proto INTEGER NOT NULL DEFAULT 0,
                        hostname_raw TEXT NOT NULL DEFAULT '',
                        mods_csv TEXT NOT NULL DEFAULT '',
                        sens_pct INTEGER NOT NULL DEFAULT -1,
                        pack_dl_ms INTEGER NOT NULL DEFAULT -1
                    )
                    """);
            st.execute("CREATE INDEX IF NOT EXISTS idx_sessions_uuid_join ON profile_sessions(uuid, join_ts DESC)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_sessions_join ON profile_sessions(join_ts DESC)");

            st.execute("""
                    CREATE TABLE IF NOT EXISTS co_online_pairs (
                        uuid_a TEXT NOT NULL,
                        uuid_b TEXT NOT NULL,
                        active_overlap_sec INTEGER NOT NULL DEFAULT 0,
                        episodes INTEGER NOT NULL DEFAULT 0,
                        last_overlap_ts INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (uuid_a, uuid_b)
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS handoff_pairs (
                        uuid_a TEXT NOT NULL,
                        uuid_b TEXT NOT NULL,
                        handoff_count INTEGER NOT NULL DEFAULT 0,
                        fast_count INTEGER NOT NULL DEFAULT 0,
                        min_gap_ms INTEGER NOT NULL DEFAULT 999999999,
                        last_ts INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (uuid_a, uuid_b)
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS staff_links (
                        uuid_a TEXT NOT NULL,
                        uuid_b TEXT NOT NULL,
                        relation TEXT NOT NULL,
                        reason TEXT NOT NULL DEFAULT '',
                        added_by TEXT NOT NULL DEFAULT 'system',
                        added_at INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (uuid_a, uuid_b)
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS watchlist (
                        rule_key TEXT PRIMARY KEY,
                        action TEXT NOT NULL,
                        reason TEXT NOT NULL DEFAULT '',
                        added_by TEXT NOT NULL DEFAULT 'system',
                        added_at INTEGER NOT NULL DEFAULT 0
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS meta (
                        meta_key TEXT PRIMARY KEY,
                        meta_val TEXT NOT NULL
                    )
                    """);
        }
        migrateSchemaColumnsIfNeeded(c);
    }

    /**
     * Idempotent v1.0.0 -&gt; v1.1.0 schema auto-migration using {@code PRAGMA table_info}
     * and {@code ALTER TABLE ... ADD COLUMN} without losing any existing records.
     */
    private void migrateSchemaColumnsIfNeeded(Connection c) throws SQLException {
        ensureColumnExists(c, "profiles", "rtt_ip", "TEXT NOT NULL DEFAULT ''");
        ensureColumnExists(c, "profiles", "rtt_min_ms", "INTEGER NOT NULL DEFAULT -1");
        ensureColumnExists(c, "profiles", "rtt_med_ms", "INTEGER NOT NULL DEFAULT -1");
        ensureColumnExists(c, "profiles", "rtt_jitter_ms", "INTEGER NOT NULL DEFAULT -1");
        ensureColumnExists(c, "profiles", "rtt_samples", "INTEGER NOT NULL DEFAULT 0");
        ensureColumnExists(c, "profiles", "handshake_seq", "TEXT NOT NULL DEFAULT ''");
        ensureColumnExists(c, "profiles", "handshake_seq_hash", "TEXT NOT NULL DEFAULT ''");
        ensureColumnExists(c, "profiles", "login_bot_flags", "TEXT NOT NULL DEFAULT ''");

        ensureColumnExists(c, "ip_intel", "region", "TEXT NOT NULL DEFAULT ''");
        ensureColumnExists(c, "ip_intel", "rdns_city", "TEXT NOT NULL DEFAULT ''");
        ensureColumnExists(c, "ip_intel", "lat", "REAL NOT NULL DEFAULT 0.0");
        ensureColumnExists(c, "ip_intel", "lon", "REAL NOT NULL DEFAULT 0.0");
        ensureColumnExists(c, "ip_intel", "tz_name", "TEXT NOT NULL DEFAULT ''");
        ensureColumnExists(c, "ip_intel", "utc_offset_sec", "INTEGER NOT NULL DEFAULT 99999");
        ensureColumnExists(c, "ip_intel", "risk_score", "INTEGER NOT NULL DEFAULT -1");
        ensureColumnExists(c, "ip_intel", "proxy_type", "TEXT NOT NULL DEFAULT ''");
    }

    private static void ensureColumnExists(Connection c, String table, String col, String definition) throws SQLException {
        boolean found = false;
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("PRAGMA table_info(" + table + ")")) {
            while (rs.next()) {
                if (col.equalsIgnoreCase(rs.getString("name"))) {
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            try (Statement st = c.createStatement()) {
                st.execute("ALTER TABLE " + table + " ADD COLUMN " + col + " " + definition);
            }
        }
    }

    private void pruneOldSessions(Connection c) {
        long cutoff = System.currentTimeMillis() - SESSION_RETENTION_MS;
        try (PreparedStatement ps = c.prepareStatement("DELETE FROM profile_sessions WHERE join_ts < ?")) {
            ps.setLong(1, cutoff);
            ps.executeUpdate();
        } catch (SQLException ignored) {
        }
    }

    private LoadedSnapshot readFullSnapshot(Connection c) throws SQLException {
        Map<UUID, Map<String, AltCorrelationEngine.IpUsage>> ipsByUuid = new HashMap<>();
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT uuid, ip, first_seen, last_seen, hits FROM profile_ips")) {
            while (rs.next()) {
                try {
                    UUID u = UUID.fromString(rs.getString(1));
                    ipsByUuid.computeIfAbsent(u, k -> new LinkedHashMap<>())
                            .put(rs.getString(2), new AltCorrelationEngine.IpUsage(rs.getLong(3), rs.getLong(4), rs.getInt(5)));
                } catch (IllegalArgumentException ignored) {
                }
            }
        }

        Map<UUID, LoadedProfileRow> profiles = new LinkedHashMap<>();
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT * FROM profiles")) {
            while (rs.next()) {
                try {
                    UUID u = UUID.fromString(rs.getString("uuid"));
                    LoadedProfileRow row = new LoadedProfileRow(
                            u,
                            rs.getString("last_name"),
                            splitCsvList(rs.getString("names_csv")),
                            rs.getLong("first_seen"),
                            rs.getLong("last_seen"),
                            rs.getInt("joins"),
                            rs.getLong("account_created_at"),
                            rs.getString("last_ip"),
                            rs.getString("brand"),
                            rs.getInt("brand_spoofed") != 0,
                            rs.getInt("proto"),
                            rs.getString("hostname_raw"),
                            rs.getString("hostname_norm"),
                            splitCsvSet(rs.getString("session_mods_csv")),
                            splitCsvSet(rs.getString("lifetime_mods_csv")),
                            rs.getString("locale"),
                            rs.getInt("view_distance"),
                            rs.getInt("skin_parts"),
                            rs.getString("main_hand"),
                            rs.getString("particle_vis"),
                            rs.getString("chat_vis"),
                            rs.getInt("chat_colors") != 0,
                            rs.getInt("text_filtering") != 0,
                            rs.getInt("allows_listing") != 0,
                            rs.getInt("sens_mode_pct"),
                            rs.getDouble("sens_raw"),
                            rs.getDouble("sens_conf"),
                            rs.getInt("sens_samples"),
                            MouseSensitivityAnalyzer.decodeHistory(rs.getString("sens_history_csv")),
                            rs.getLong("first_pack_dl_ms"),
                            rs.getString("first_pack_sha1"),
                            rs.getString("first_pack_cached_tier"),
                            rs.getLong("pack_accept_ms"),
                            rs.getLong("pack_download_ms"),
                            rs.getLong("pack_apply_ms"),
                            rs.getLong("last_pack_ms"),
                            rs.getLong("min_pack_ms"),
                            rs.getInt("voice_installed") != 0,
                            rs.getInt("voice_connected") != 0,
                            rs.getInt("voice_disabled") != 0,
                            rs.getString("login_start_uuid"),
                            AltCorrelationEngine.decodeActiveHours(rs.getString("active_hours_csv")),
                            rs.getString("fingerprint_hash"),
                            nz(rs.getString("rtt_ip")),
                            rs.getInt("rtt_min_ms"),
                            rs.getInt("rtt_med_ms"),
                            rs.getInt("rtt_jitter_ms"),
                            rs.getInt("rtt_samples"),
                            nz(rs.getString("handshake_seq")),
                            nz(rs.getString("handshake_seq_hash")),
                            nz(rs.getString("login_bot_flags")),
                            ipsByUuid.getOrDefault(u, Map.of())
                    );
                    profiles.put(u, row);
                } catch (IllegalArgumentException ignored) {
                }
            }
        }

        Map<String, IpIntelClassifier.IpIntelRecord> ipIntel = new HashMap<>();
        List<Map.Entry<String, String>> rdnsBackfills = new ArrayList<>();
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT * FROM ip_intel")) {
            while (rs.next()) {
                String ip = rs.getString("ip");
                String country = nz(rs.getString("country"));
                String city = nz(rs.getString("city"));
                String region = nz(rs.getString("region"));
                String rdns = nz(rs.getString("rdns"));
                String rdnsCity = nz(rs.getString("rdns_city"));
                if (rdnsCity.isEmpty() && !rdns.isEmpty()) {
                    rdnsCity = IpIntelClassifier.inferCityFromRdns(rdns);
                    if (!rdnsCity.isEmpty()) {
                        rdnsBackfills.add(Map.entry(ip, rdnsCity));
                    }
                }
                String asn = nz(rs.getString("asn"));
                String org = nz(rs.getString("org"));
                boolean proxy = rs.getInt("is_proxy") != 0;
                boolean hosting = rs.getInt("is_hosting") != 0;
                boolean mobile = rs.getInt("is_mobile") != 0;
                double lat = rs.getDouble("lat");
                double lon = rs.getDouble("lon");
                String tzName = nz(rs.getString("tz_name"));
                int utcOffsetSec = rs.getInt("utc_offset_sec");
                int riskScore = rs.getInt("risk_score");
                String proxyType = nz(rs.getString("proxy_type"));
                IpIntelClassifier.NetClass nc = IpIntelClassifier.NetClass.parse(rs.getString("net_class"));
                if (nc == IpIntelClassifier.NetClass.UNKNOWN) {
                    nc = IpIntelClassifier.classify(ip, asn, org, rdns, proxy, hosting, mobile, riskScore, proxyType);
                }
                ipIntel.put(ip, new IpIntelClassifier.IpIntelRecord(
                        ip, country, city, region, rdnsCity, asn, org, rdns, nc,
                        proxy, hosting, mobile, lat, lon, tzName, utcOffsetSec, riskScore, proxyType,
                        rs.getLong("fetched_at")
                ));
            }
        }
        if (!rdnsBackfills.isEmpty()) {
            try (PreparedStatement ps = c.prepareStatement("UPDATE ip_intel SET rdns_city = ? WHERE ip = ?")) {
                for (Map.Entry<String, String> bf : rdnsBackfills) {
                    ps.setString(1, bf.getValue());
                    ps.setString(2, bf.getKey());
                    ps.addBatch();
                }
                ps.executeBatch();
            } catch (SQLException ignored) {
            }
        }

        Map<String, LoadedWatchRule> watchlist = new LinkedHashMap<>();
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT rule_key, action, reason, added_by, added_at FROM watchlist")) {
            while (rs.next()) {
                String k = rs.getString(1).toLowerCase(Locale.ROOT);
                watchlist.put(k, new LoadedWatchRule(k, rs.getString(2), rs.getString(3), rs.getString(4), rs.getLong(5)));
            }
        }

        Map<String, long[]> coOnlineMap = new HashMap<>();
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT uuid_a, uuid_b, active_overlap_sec, episodes FROM co_online_pairs")) {
            while (rs.next()) {
                coOnlineMap.put(pairKey(rs.getString(1), rs.getString(2)), new long[]{rs.getLong(3), rs.getInt(4)});
            }
        }

        Map<String, long[]> handoffMap = new HashMap<>();
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT uuid_a, uuid_b, handoff_count, fast_count, min_gap_ms FROM handoff_pairs")) {
            while (rs.next()) {
                handoffMap.put(pairKey(rs.getString(1), rs.getString(2)), new long[]{rs.getInt(3), rs.getInt(4), rs.getLong(5)});
            }
        }

        Set<String> allPairKeys = new LinkedHashSet<>(coOnlineMap.keySet());
        allPairKeys.addAll(handoffMap.keySet());
        Map<String, AltCorrelationEngine.PairTemporalStats> temporalPairs = new HashMap<>();
        for (String pk : allPairKeys) {
            long[] co = coOnlineMap.getOrDefault(pk, new long[]{0L, 0L});
            long[] ho = handoffMap.getOrDefault(pk, new long[]{0L, 0L, Long.MAX_VALUE});
            temporalPairs.put(pk, new AltCorrelationEngine.PairTemporalStats(
                    co[0], (int) co[1], (int) ho[0], ho[2], (int) ho[1]
            ));
        }

        Map<String, LoadedStaffLink> staffLinks = new HashMap<>();
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT uuid_a, uuid_b, relation, reason, added_by, added_at FROM staff_links")) {
            while (rs.next()) {
                try {
                    UUID a = UUID.fromString(rs.getString(1));
                    UUID b = UUID.fromString(rs.getString(2));
                    staffLinks.put(pairKey(a, b), new LoadedStaffLink(
                            a, b, AltCorrelationEngine.StaffRelation.parse(rs.getString(3)),
                            rs.getString(4), rs.getString(5), rs.getLong(6)
                    ));
                } catch (IllegalArgumentException ignored) {
                }
            }
        }

        List<UUID> recentUuids = new ArrayList<>();
        try (Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT uuid FROM profiles ORDER BY last_seen DESC LIMIT 30")) {
            while (rs.next()) {
                try {
                    recentUuids.add(UUID.fromString(rs.getString(1)));
                } catch (IllegalArgumentException ignored) {
                }
            }
        }

        logger.info("[TraceSentinel] Loaded SQLite forensics.db: profiles=" + profiles.size()
                + ", ipIntel=" + ipIntel.size() + ", watchRules=" + watchlist.size()
                + ", temporalPairs=" + temporalPairs.size() + ".");

        return new LoadedSnapshot(profiles, ipIntel, watchlist, temporalPairs, staffLinks, recentUuids);
    }

    // =========================================================================
    // Synchronous barriers & queries (serialized onto dedicated DB thread)
    // =========================================================================

    /**
     * Blocks until all previously enqueued database and forensic log tasks have completed.
     */
    public void flushSync() {
        if (!dbExecutor.isShutdown()) {
            try {
                CompletableFuture.runAsync(() -> {
                }, dbExecutor).get(5, TimeUnit.SECONDS);
            } catch (Exception ignored) {
            }
        }
        if (!logExecutor.isShutdown()) {
            try {
                CompletableFuture.runAsync(() -> {
                }, logExecutor).get(5, TimeUnit.SECONDS);
            } catch (Exception ignored) {
            }
        }
    }

    /**
     * Queries recent sessions for a given player UUID (or globally if {@code uuid} is null).
     * Executes safely on the single SQLite thread to avoid concurrent connection access.
     */
    public List<SessionRecord> queryRecentSessionsSync(UUID uuid, int limit) {
        if (!available || shuttingDown) {
            return List.of();
        }
        try {
            return queryRecentSessionsAsync(uuid, limit).get(5, TimeUnit.SECONDS);
        } catch (Exception ex) {
            return List.of();
        }
    }

    public CompletableFuture<List<SessionRecord>> queryRecentSessionsAsync(UUID uuid, int limit) {
        if (!available || shuttingDown || dbExecutor.isShutdown()) {
            return CompletableFuture.completedFuture(List.of());
        }
        int clamped = Math.max(1, Math.min(200, limit));
        return CompletableFuture.supplyAsync(() -> {
            if (conn == null) {
                return List.of();
            }
            String sql = uuid != null
                    ? "SELECT id, uuid, ip, join_ts, quit_ts, active_sec, brand, proto, hostname_raw, mods_csv, sens_pct, pack_dl_ms "
                    + "FROM profile_sessions WHERE uuid = ? ORDER BY join_ts DESC LIMIT ?"
                    : "SELECT id, uuid, ip, join_ts, quit_ts, active_sec, brand, proto, hostname_raw, mods_csv, sens_pct, pack_dl_ms "
                    + "FROM profile_sessions ORDER BY join_ts DESC LIMIT ?";
            List<SessionRecord> out = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                if (uuid != null) {
                    ps.setString(1, uuid.toString());
                    ps.setInt(2, clamped);
                } else {
                    ps.setInt(1, clamped);
                }
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        try {
                            out.add(new SessionRecord(
                                    rs.getLong(1),
                                    UUID.fromString(rs.getString(2)),
                                    rs.getString(3),
                                    rs.getLong(4),
                                    rs.getLong(5),
                                    rs.getInt(6),
                                    rs.getString(7),
                                    rs.getInt(8),
                                    rs.getString(9),
                                    splitCsvSet(rs.getString(10)),
                                    rs.getInt(11),
                                    rs.getLong(12)
                            ));
                        } catch (IllegalArgumentException ignored) {
                        }
                    }
                }
            } catch (SQLException ex) {
                logger.warning("[TraceSentinel] Failed to query recent sessions: " + ex.getMessage());
            }
            return List.copyOf(out);
        }, dbExecutor);
    }

    // =========================================================================
    // Asynchronous write operations (single writer thread, zero main/Netty lock)
    // =========================================================================

    public void saveProfileAsync(LoadedProfileRow row) {
        if (!available || shuttingDown || row == null) {
            return;
        }
        dbExecutor.execute(() -> {
            try {
                upsertProfileSync(conn, row);
            } catch (SQLException ex) {
                logger.warning("[TraceSentinel] Failed to save profile " + row.lastName() + ": " + ex.getMessage());
            }
        });
    }

    public void saveProfileIpAsync(UUID uuid, String ip, long firstSeen, long lastSeen, int hits) {
        if (!available || shuttingDown || uuid == null || ip == null || ip.isBlank()) {
            return;
        }
        dbExecutor.execute(() -> {
            try {
                upsertProfileIpSync(conn, uuid, ip, firstSeen, lastSeen, hits);
            } catch (SQLException ignored) {
            }
        });
    }

    public void saveIpIntelAsync(IpIntelClassifier.IpIntelRecord rec) {
        if (!available || shuttingDown || rec == null || rec.ip().isEmpty()) {
            return;
        }
        dbExecutor.execute(() -> {
            try {
                upsertIpIntelSync(conn, rec);
            } catch (SQLException ignored) {
            }
        });
    }

    public void insertSessionAsync(SessionRecord rec) {
        if (!available || shuttingDown || rec == null) {
            return;
        }
        dbExecutor.execute(() -> {
            String sql = """
                    INSERT INTO profile_sessions(uuid, ip, join_ts, quit_ts, active_sec, brand, proto, hostname_raw, mods_csv, sens_pct, pack_dl_ms)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, rec.uuid().toString());
                ps.setString(2, rec.ip());
                ps.setLong(3, rec.joinTs());
                ps.setLong(4, rec.quitTs());
                ps.setInt(5, rec.activeSec());
                ps.setString(6, rec.brand());
                ps.setInt(7, rec.proto());
                ps.setString(8, rec.hostnameRaw());
                ps.setString(9, joinCappedCsv(rec.modNamespaces(), AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE, 8192));
                ps.setInt(10, rec.sensPct());
                ps.setLong(11, rec.packDlMs());
                ps.executeUpdate();
            } catch (SQLException ignored) {
            }
        });
    }

    public void saveCoOnlinePairAsync(UUID u1, UUID u2, long totalSec, int episodes, long lastTs) {
        if (!available || shuttingDown || u1 == null || u2 == null || u1.equals(u2)) {
            return;
        }
        String[] pair = orderedPair(u1, u2);
        dbExecutor.execute(() -> {
            String sql = """
                    INSERT INTO co_online_pairs(uuid_a, uuid_b, active_overlap_sec, episodes, last_overlap_ts)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(uuid_a, uuid_b) DO UPDATE SET
                        active_overlap_sec = excluded.active_overlap_sec,
                        episodes = excluded.episodes,
                        last_overlap_ts = excluded.last_overlap_ts
                    """;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, pair[0]);
                ps.setString(2, pair[1]);
                ps.setLong(3, totalSec);
                ps.setInt(4, episodes);
                ps.setLong(5, lastTs);
                ps.executeUpdate();
            } catch (SQLException ignored) {
            }
        });
    }

    public void saveHandoffPairAsync(UUID u1, UUID u2, int count, int fastCount, long minGapMs, long lastTs) {
        if (!available || shuttingDown || u1 == null || u2 == null || u1.equals(u2)) {
            return;
        }
        String[] pair = orderedPair(u1, u2);
        dbExecutor.execute(() -> {
            String sql = """
                    INSERT INTO handoff_pairs(uuid_a, uuid_b, handoff_count, fast_count, min_gap_ms, last_ts)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(uuid_a, uuid_b) DO UPDATE SET
                        handoff_count = excluded.handoff_count,
                        fast_count = excluded.fast_count,
                        min_gap_ms = excluded.min_gap_ms,
                        last_ts = excluded.last_ts
                    """;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, pair[0]);
                ps.setString(2, pair[1]);
                ps.setInt(3, count);
                ps.setInt(4, fastCount);
                ps.setLong(5, minGapMs);
                ps.setLong(6, lastTs);
                ps.executeUpdate();
            } catch (SQLException ignored) {
            }
        });
    }

    public void saveWatchRuleAsync(LoadedWatchRule rule) {
        if (!available || shuttingDown || rule == null) {
            return;
        }
        dbExecutor.execute(() -> {
            try {
                upsertWatchRuleSync(conn, rule);
            } catch (SQLException ignored) {
            }
        });
    }

    public void deleteWatchRuleAsync(String key) {
        if (!available || shuttingDown || key == null) {
            return;
        }
        dbExecutor.execute(() -> {
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM watchlist WHERE rule_key = ?")) {
                ps.setString(1, key.toLowerCase(Locale.ROOT));
                ps.executeUpdate();
            } catch (SQLException ignored) {
            }
        });
    }

    public void saveStaffLinkAsync(LoadedStaffLink link) {
        if (!available || shuttingDown || link == null) {
            return;
        }
        String[] pair = orderedPair(link.uuidA(), link.uuidB());
        dbExecutor.execute(() -> {
            String sql = """
                    INSERT INTO staff_links(uuid_a, uuid_b, relation, reason, added_by, added_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(uuid_a, uuid_b) DO UPDATE SET
                        relation = excluded.relation,
                        reason = excluded.reason,
                        added_by = excluded.added_by,
                        added_at = excluded.added_at
                    """;
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, pair[0]);
                ps.setString(2, pair[1]);
                ps.setString(3, link.relation().name());
                ps.setString(4, link.reason());
                ps.setString(5, link.addedBy());
                ps.setLong(6, link.addedAt());
                ps.executeUpdate();
            } catch (SQLException ignored) {
            }
        });
    }

    public void deleteStaffLinkAsync(UUID u1, UUID u2) {
        if (!available || shuttingDown || u1 == null || u2 == null) {
            return;
        }
        String[] pair = orderedPair(u1, u2);
        dbExecutor.execute(() -> {
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM staff_links WHERE uuid_a = ? AND uuid_b = ?")) {
                ps.setString(1, pair[0]);
                ps.setString(2, pair[1]);
                ps.executeUpdate();
            } catch (SQLException ignored) {
            }
        });
    }

    private void upsertProfileSync(Connection c, LoadedProfileRow r) throws SQLException {
        String sql = """
                INSERT INTO profiles(
                    uuid, last_name, names_csv, first_seen, last_seen, joins, account_created_at,
                    last_ip, brand, brand_spoofed, proto, hostname_raw, hostname_norm,
                    session_mods_csv, lifetime_mods_csv, locale, view_distance, skin_parts,
                    main_hand, particle_vis, chat_vis, chat_colors, text_filtering, allows_listing,
                    sens_mode_pct, sens_raw, sens_conf, sens_samples, sens_history_csv,
                    first_pack_dl_ms, first_pack_sha1, first_pack_cached_tier,
                    pack_accept_ms, pack_download_ms, pack_apply_ms, last_pack_ms, min_pack_ms,
                    voice_installed, voice_connected, voice_disabled, login_start_uuid,
                    active_hours_csv, fingerprint_hash,
                    rtt_ip, rtt_min_ms, rtt_med_ms, rtt_jitter_ms, rtt_samples,
                    handshake_seq, handshake_seq_hash, login_bot_flags
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(uuid) DO UPDATE SET
                    last_name=excluded.last_name,
                    names_csv=excluded.names_csv,
                    first_seen=excluded.first_seen,
                    last_seen=excluded.last_seen,
                    joins=excluded.joins,
                    account_created_at=excluded.account_created_at,
                    last_ip=excluded.last_ip,
                    brand=excluded.brand,
                    brand_spoofed=excluded.brand_spoofed,
                    proto=excluded.proto,
                    hostname_raw=excluded.hostname_raw,
                    hostname_norm=excluded.hostname_norm,
                    session_mods_csv=excluded.session_mods_csv,
                    lifetime_mods_csv=excluded.lifetime_mods_csv,
                    locale=excluded.locale,
                    view_distance=excluded.view_distance,
                    skin_parts=excluded.skin_parts,
                    main_hand=excluded.main_hand,
                    particle_vis=excluded.particle_vis,
                    chat_vis=excluded.chat_vis,
                    chat_colors=excluded.chat_colors,
                    text_filtering=excluded.text_filtering,
                    allows_listing=excluded.allows_listing,
                    sens_mode_pct=excluded.sens_mode_pct,
                    sens_raw=excluded.sens_raw,
                    sens_conf=excluded.sens_conf,
                    sens_samples=excluded.sens_samples,
                    sens_history_csv=excluded.sens_history_csv,
                    first_pack_dl_ms=excluded.first_pack_dl_ms,
                    first_pack_sha1=excluded.first_pack_sha1,
                    first_pack_cached_tier=excluded.first_pack_cached_tier,
                    pack_accept_ms=excluded.pack_accept_ms,
                    pack_download_ms=excluded.pack_download_ms,
                    pack_apply_ms=excluded.pack_apply_ms,
                    last_pack_ms=excluded.last_pack_ms,
                    min_pack_ms=excluded.min_pack_ms,
                    voice_installed=excluded.voice_installed,
                    voice_connected=excluded.voice_connected,
                    voice_disabled=excluded.voice_disabled,
                    login_start_uuid=excluded.login_start_uuid,
                    active_hours_csv=excluded.active_hours_csv,
                    fingerprint_hash=excluded.fingerprint_hash,
                    rtt_ip=excluded.rtt_ip,
                    rtt_min_ms=excluded.rtt_min_ms,
                    rtt_med_ms=excluded.rtt_med_ms,
                    rtt_jitter_ms=excluded.rtt_jitter_ms,
                    rtt_samples=excluded.rtt_samples,
                    handshake_seq=excluded.handshake_seq,
                    handshake_seq_hash=excluded.handshake_seq_hash,
                    login_bot_flags=excluded.login_bot_flags
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            int i = 1;
            ps.setString(i++, r.uuid().toString());
            ps.setString(i++, nz(r.lastName()));
            ps.setString(i++, String.join(",", r.names()));
            ps.setLong(i++, r.firstSeen());
            ps.setLong(i++, r.lastSeen());
            ps.setInt(i++, r.joins());
            ps.setLong(i++, r.accountCreatedAt());
            ps.setString(i++, nz(r.lastIp()));
            ps.setString(i++, nz(r.brand()));
            ps.setInt(i++, r.brandSpoofed() ? 1 : 0);
            ps.setInt(i++, r.proto());
            ps.setString(i++, nz(r.hostnameRaw()));
            ps.setString(i++, nz(r.hostnameNorm()));
            ps.setString(i++, joinCappedCsv(r.sessionMods(), AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE, 8192));
            ps.setString(i++, joinCappedCsv(r.lifetimeMods(), AltCorrelationEngine.MAX_CHANNELS_PER_PROFILE, 8192));
            ps.setString(i++, nz(r.locale()));
            ps.setInt(i++, r.viewDistance());
            ps.setInt(i++, r.skinParts());
            ps.setString(i++, nz(r.mainHand()));
            ps.setString(i++, nz(r.particleVis()));
            ps.setString(i++, nz(r.chatVis()));
            ps.setInt(i++, r.chatColors() ? 1 : 0);
            ps.setInt(i++, r.textFiltering() ? 1 : 0);
            ps.setInt(i++, r.allowsListing() ? 1 : 0);
            ps.setInt(i++, r.sensModePct());
            ps.setDouble(i++, r.sensRaw());
            ps.setDouble(i++, r.sensConf());
            ps.setInt(i++, r.sensSamples());
            ps.setString(i++, MouseSensitivityAnalyzer.encodeHistory(r.sensHistory()));
            ps.setLong(i++, r.firstPackDlMs());
            ps.setString(i++, nz(r.firstPackSha1()));
            ps.setString(i++, nz(r.firstPackCachedTier()));
            ps.setLong(i++, r.packAcceptMs());
            ps.setLong(i++, r.packDownloadMs());
            ps.setLong(i++, r.packApplyMs());
            ps.setLong(i++, r.lastPackMs());
            ps.setLong(i++, r.minPackMs());
            ps.setInt(i++, r.voiceInstalled() ? 1 : 0);
            ps.setInt(i++, r.voiceConnected() ? 1 : 0);
            ps.setInt(i++, r.voiceDisabled() ? 1 : 0);
            ps.setString(i++, nz(r.loginStartUuid()));
            ps.setString(i++, AltCorrelationEngine.encodeActiveHours(r.activeHours()));
            ps.setString(i++, nz(r.fingerprintHash()));
            ps.setString(i++, nz(r.rttIp()));
            ps.setInt(i++, r.rttMinMs());
            ps.setInt(i++, r.rttMedMs());
            ps.setInt(i++, r.rttJitterMs());
            ps.setInt(i++, r.rttSamples());
            ps.setString(i++, nz(r.handshakeSeq()));
            ps.setString(i++, nz(r.handshakeSeqHash()));
            ps.setString(i, nz(r.loginBotFlags()));
            ps.executeUpdate();
        }
    }

    private void upsertProfileIpSync(Connection c, UUID uuid, String ip, long firstSeen, long lastSeen, int hits) throws SQLException {
        String sql = """
                INSERT INTO profile_ips(uuid, ip, subnet24, subnet20, subnet64, first_seen, last_seen, hits)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(uuid, ip) DO UPDATE SET
                    first_seen = MIN(profile_ips.first_seen, excluded.first_seen),
                    last_seen = MAX(profile_ips.last_seen, excluded.last_seen),
                    hits = MAX(profile_ips.hits, excluded.hits)
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, uuid.toString());
            ps.setString(2, ip);
            ps.setString(3, IpIntelClassifier.subnet24(ip));
            ps.setString(4, IpIntelClassifier.subnet20(ip));
            ps.setString(5, IpIntelClassifier.subnet64(ip));
            ps.setLong(6, firstSeen);
            ps.setLong(7, lastSeen);
            ps.setInt(8, Math.max(1, hits));
            ps.executeUpdate();
        }
    }

    private void upsertIpIntelSync(Connection c, IpIntelClassifier.IpIntelRecord r) throws SQLException {
        String sql = """
                INSERT INTO ip_intel(
                    ip, country, city, region, rdns_city, asn, org, rdns, net_class,
                    is_proxy, is_hosting, is_mobile, lat, lon, tz_name, utc_offset_sec,
                    risk_score, proxy_type, fetched_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    country=excluded.country, city=excluded.city, region=excluded.region,
                    rdns_city=excluded.rdns_city, asn=excluded.asn, org=excluded.org,
                    rdns=excluded.rdns, net_class=excluded.net_class, is_proxy=excluded.is_proxy,
                    is_hosting=excluded.is_hosting, is_mobile=excluded.is_mobile,
                    lat=excluded.lat, lon=excluded.lon, tz_name=excluded.tz_name,
                    utc_offset_sec=excluded.utc_offset_sec, risk_score=excluded.risk_score,
                    proxy_type=excluded.proxy_type, fetched_at=excluded.fetched_at
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            int i = 1;
            ps.setString(i++, r.ip());
            ps.setString(i++, nz(r.country()));
            ps.setString(i++, nz(r.city()));
            ps.setString(i++, nz(r.region()));
            ps.setString(i++, nz(r.rdnsCity()));
            ps.setString(i++, nz(r.asn()));
            ps.setString(i++, nz(r.org()));
            ps.setString(i++, nz(r.rdns()));
            ps.setString(i++, r.netClass().name());
            ps.setInt(i++, r.proxy() ? 1 : 0);
            ps.setInt(i++, r.hosting() ? 1 : 0);
            ps.setInt(i++, r.mobile() ? 1 : 0);
            ps.setDouble(i++, r.lat());
            ps.setDouble(i++, r.lon());
            ps.setString(i++, nz(r.timezone()));
            ps.setInt(i++, r.utcOffsetSec());
            ps.setInt(i++, r.riskScore());
            ps.setString(i++, nz(r.proxyType()));
            ps.setLong(i, r.fetchedAt());
            ps.executeUpdate();
        }
    }

    private void upsertWatchRuleSync(Connection c, LoadedWatchRule r) throws SQLException {
        String sql = """
                INSERT INTO watchlist(rule_key, action, reason, added_by, added_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(rule_key) DO UPDATE SET
                    action=excluded.action, reason=excluded.reason, added_by=excluded.added_by, added_at=excluded.added_at
                """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, r.key().toLowerCase(Locale.ROOT));
            ps.setString(2, r.action());
            ps.setString(3, nz(r.reason()));
            ps.setString(4, nz(r.addedBy()));
            ps.setLong(5, r.addedAt());
            ps.executeUpdate();
        }
    }

    // =========================================================================
    // Rotating forensics.log + bounded async RandomAccessFile tail reader
    // =========================================================================

    public void appendLogAsync(String line) {
        if (line == null || line.isBlank() || logExecutor.isShutdown()) {
            return;
        }
        String stamped = "[" + logFormatter.format(Instant.now()) + "] " + line + System.lineSeparator();
        try {
            logExecutor.execute(() -> {
                try {
                    Files.createDirectories(dataFolder);
                    rotateLogIfNeeded();
                    Files.writeString(
                            forensicsLogPath,
                            stamped,
                            StandardCharsets.UTF_8,
                            StandardOpenOption.CREATE,
                            StandardOpenOption.APPEND
                    );
                } catch (IOException ignored) {
                }
            });
        } catch (RejectedExecutionException ignored) {
            // Bounded log queue saturated under flood — drop safely without heap growth
        }
    }

    private void rotateLogIfNeeded() {
        try {
            if (!Files.isRegularFile(forensicsLogPath) || Files.size(forensicsLogPath) < MAX_LOG_BYTES) {
                return;
            }
            for (int i = MAX_LOG_ARCHIVES; i >= 1; i--) {
                Path older = dataFolder.resolve("forensics.log." + i);
                if (i == MAX_LOG_ARCHIVES) {
                    Files.deleteIfExists(older);
                } else {
                    Path next = dataFolder.resolve("forensics.log." + (i + 1));
                    if (Files.exists(older)) {
                        Files.move(older, next, StandardCopyOption.REPLACE_EXISTING);
                    }
                }
            }
            Files.move(forensicsLogPath, dataFolder.resolve("forensics.log.1"), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException ignored) {
        }
    }

    /** Asynchronously reads up to the last {@code maxLines} lines of {@code forensics.log} (max 64 KB tail). */
    public CompletableFuture<List<String>> readLogTailAsync(int maxLines) {
        int clamped = Math.max(1, Math.min(40, maxLines));
        try {
            return CompletableFuture.supplyAsync(() -> readTailSync(forensicsLogPath, clamped), logExecutor);
        } catch (RejectedExecutionException ex) {
            return CompletableFuture.completedFuture(List.of());
        }
    }

    public static List<String> readTailSync(Path path, int maxLines) {
        if (path == null) {
            return List.of();
        }
        return readTailSync(path.toFile(), maxLines);
    }

    public static List<String> readTailSync(File file, int maxLines) {
        if (file == null || !file.isFile() || file.length() == 0L) {
            return List.of();
        }
        try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
            long fileLen = raf.length();
            int window = (int) Math.min(fileLen, 64 * 1024L);
            long startPos = fileLen - window;
            raf.seek(startPos);
            byte[] buf = new byte[window];
            raf.readFully(buf);
            String chunk = new String(buf, StandardCharsets.UTF_8);
            if (startPos > 0L) {
                int firstNl = chunk.indexOf('\n');
                if (firstNl >= 0 && firstNl + 1 < chunk.length()) {
                    chunk = chunk.substring(firstNl + 1);
                }
            }
            String[] all = chunk.split("\\r?\\n");
            List<String> out = new ArrayList<>();
            int from = Math.max(0, all.length - maxLines);
            for (int i = from; i < all.length; i++) {
                if (!all[i].isBlank()) {
                    out.add(all[i]);
                }
            }
            return out;
        } catch (IOException ex) {
            return List.of();
        }
    }

    public void shutdown() {
        shuttingDown = true;
        dbExecutor.shutdown();
        try {
            dbExecutor.awaitTermination(4, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        if (conn != null) {
            try (Statement st = conn.createStatement()) {
                st.execute("PRAGMA wal_checkpoint(TRUNCATE)");
            } catch (SQLException ignored) {
            }
            try {
                conn.close();
            } catch (SQLException ignored) {
            }
            conn = null;
        }
        available = false;
        if (sqliteClassLoader != null) {
            try {
                sqliteClassLoader.close();
            } catch (IOException ignored) {
            }
            sqliteClassLoader = null;
        }
        logExecutor.shutdown();
        try {
            logExecutor.awaitTermination(2, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    // =========================================================================
    // Utilities
    // =========================================================================

    public static String[] orderedPair(UUID a, UUID b) {
        String sa = a.toString();
        String sb = b.toString();
        return sa.compareTo(sb) <= 0 ? new String[]{sa, sb} : new String[]{sb, sa};
    }

    public static String pairKey(UUID a, UUID b) {
        String[] p = orderedPair(a, b);
        return p[0] + "|" + p[1];
    }

    public static String pairKey(String sa, String sb) {
        return sa.compareTo(sb) <= 0 ? (sa + "|" + sb) : (sb + "|" + sa);
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    private static String joinCappedCsv(Collection<String> items, int maxItems, int maxChars) {
        if (items == null || items.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (String item : items) {
            if (item == null || item.isBlank()) {
                continue;
            }
            if (count >= maxItems) {
                break;
            }
            String clean = item.trim();
            int addLen = (count > 0 ? 1 : 0) + clean.length();
            if (sb.length() + addLen > maxChars) {
                break;
            }
            if (count > 0) {
                sb.append(',');
            }
            sb.append(clean);
            count++;
        }
        return sb.toString();
    }

    private static List<String> splitCsvList(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String part : raw.split(",")) {
            String t = part.trim();
            if (!t.isEmpty()) {
                out.add(t);
            }
        }
        return out;
    }

    private static Set<String> splitCsvSet(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        Set<String> out = new TreeSet<>();
        for (String part : raw.split(",")) {
            String t = part.trim();
            if (!t.isEmpty()) {
                out.add(t);
            }
        }
        return out;
    }
}
