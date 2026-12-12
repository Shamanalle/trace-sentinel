package com.kasper.tracesentinel.common;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.ClusterInfo;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.ConfidenceTier;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.CorrelationResult;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.EvidenceItem;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.IpUsage;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.ProfileView;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.GeoRttStatus;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.GeoRttVerdict;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.IpIntelRecord;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.NetClass;
import com.kasper.tracesentinel.common.report.DossierExporter;
import com.kasper.tracesentinel.common.report.DossierExporter.DossierData;
import com.kasper.tracesentinel.common.report.DossierExporter.Format;
import com.kasper.tracesentinel.common.storage.ForensicsStore.SessionRecord;
import com.kasper.tracesentinel.common.webhook.DiscordWebhookNotifier;
import com.kasper.tracesentinel.common.webhook.DiscordWebhookNotifier.AlertPayload;
import com.kasper.tracesentinel.common.webhook.DiscordWebhookNotifier.AlertType;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class DossierAndWebhookTest {

    private static int[] activeHoursForUtcOffset(int utcOffset) {
        int[] local = {
                2, 1, 0, 0, 0, 0, 0, 0,
                1, 2, 4, 6, 7, 8, 9, 10,
                12, 15, 18, 20, 20, 18, 14, 8
        };
        int[] utc = new int[24];
        for (int h = 0; h < 24; h++) {
            utc[h] = local[Math.floorMod(h + utcOffset, 24)];
        }
        return utc;
    }

    private static DossierData sampleDossier(String nickname) {
        UUID mainId = UUID.fromString("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        UUID altId = UUID.fromString("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");
        long ts = 1_750_000_000_000L;

        // Player plays on UTC+3 schedule while IP claims UTC-8 (Seattle) -> timezone conflict!
        ProfileView profile = new ProfileView(
                mainId, nickname, Set.of(nickname, "OldAlias"),
                ts - 86_400_000L, ts, 12, ts - 172_800_000L,
                "198.51.100.77",
                Map.of("198.51.100.77", new IpUsage(ts - 86_400_000L, ts, 12)),
                Set.of(),
                "fabric", true, 767,
                "play.example.org:25565", "play.example.org",
                Set.of("litematica", "tweakeroo"),
                Set.of("litematica", "tweakeroo"),
                "en_us", 16, 0x5D, "LEFT", "ALL", "FULL",
                true, false, true,
                73, 73.0, 0.97, 100, 3,
                42L, "STRONG", 180L,
                true, true, false,
                "", activeHoursForUtcOffset(3),
                "", "", "",
                false, "", true,
                22L, 142, 146, 4, 12,
                "CI>BR>RG>KP>CE", "a1b2c3d4", "BRAND_SPOOF,PACK_FAST_APPLY"
        );

        IpIntelRecord intel = new IpIntelRecord(
                "198.51.100.77", "US", "Seattle", "Washington", "Seattle",
                "AS64500", "Local Fiber", "pool-sea01.localfiber.net",
                NetClass.RESIDENTIAL_PROXY, true, false, false,
                47.6062, -122.3321, "America/Los_Angeles", -28800, 78, "Compromised Server", ts
        );

        GeoRttVerdict verdict = new GeoRttVerdict(
                GeoRttStatus.HIGH_OVERHEAD, 420, 3, 67,
                "min 142 ms at 420 km (direct norm <=67 ms)"
        );

        CorrelationResult match = new CorrelationResult(
                altId, "BannedAlt", 92, ConfidenceTier.CONFIRMED,
                false, false, true, false, true, true,
                List.of(
                        new EvidenceItem("SAME_IP", "Network (IP)", "Shared IP (Residential Proxy)", 10),
                        new EvidenceItem("MOUSE_SENS_MATCH", "Mouse Biometrics", "Rare sensitivity 73%", 22)
                ),
                List.of()
        );

        ClusterInfo cluster = new ClusterInfo(Set.of(mainId, altId), 92, true, true, List.of("BannedAlt"));
        SessionRecord session = new SessionRecord(
                1L, mainId, "198.51.100.77", ts - 300_000L, ts, 295,
                "fabric", 767, "play.example.org:25565", Set.of("litematica"), 73, 42L
        );

        return new DossierData(
                ts, "SurvivalSMP", profile, intel, Map.of("198.51.100.77", intel),
                List.of(match), cluster, List.of(session),
                List.of("Escalated for ban evasion review."), verdict
        );
    }

    @Test
    void dossierExporterProducesValidV11JsonAndCompleteMarkdown() {
        DossierData data = sampleDossier("SuspectPlayer");

        // 1. Valid v1.1 JSON schema with all new telemetry blocks
        String json = DossierExporter.toJson(data);
        JsonObject root = JsonParser.parseString(json).getAsJsonObject();
        assertEquals("1.1", root.get("schemaVersion").getAsString());
        assertEquals("TraceSentinel", root.get("generator").getAsString());
        assertEquals("SurvivalSMP", root.get("server").getAsString());

        JsonObject profile = root.getAsJsonObject("profile");
        assertEquals("SuspectPlayer", profile.get("lastName").getAsString());
        assertTrue(profile.get("brandSpoofed").getAsBoolean());
        assertEquals(73, profile.getAsJsonObject("biometrics").get("sensitivityModePct").getAsInt());
        assertEquals("STRONG", profile.getAsJsonObject("resourcePack").get("cachedTier").getAsString());
        assertEquals(22L, profile.getAsJsonObject("resourcePack").get("applyMs").getAsLong());

        JsonObject hs = profile.getAsJsonObject("handshake");
        assertEquals("CI>BR>RG>KP>CE", hs.get("sequence").getAsString());
        assertEquals("a1b2c3d4", hs.get("hash").getAsString());
        assertEquals(2, hs.getAsJsonArray("anomalyFlags").size());

        JsonObject rtt = profile.getAsJsonObject("rtt");
        assertEquals(142, rtt.get("minMs").getAsInt());
        assertEquals(146, rtt.get("medianMs").getAsInt());
        assertEquals(4, rtt.get("jitterMs").getAsInt());
        assertEquals("HIGH_OVERHEAD", rtt.get("geoRttStatus").getAsString());

        JsonObject tz = profile.getAsJsonObject("timezoneEstimate");
        assertTrue(tz.get("available").getAsBoolean());
        assertTrue(tz.get("confident").getAsBoolean());
        assertTrue(tz.get("ipConflict").getAsBoolean());

        JsonObject ipObj = profile.getAsJsonArray("ips").get(0).getAsJsonObject();
        assertEquals("RESIDENTIAL_PROXY", ipObj.get("netClass").getAsString());
        assertEquals("Seattle", ipObj.get("rdnsCity").getAsString());
        assertEquals(78, ipObj.get("riskScore").getAsInt());
        assertEquals("Compromised Server", ipObj.get("proxyType").getAsString());

        JsonObject cluster = root.getAsJsonObject("cluster");
        assertEquals(2, cluster.get("size").getAsInt());
        assertTrue(cluster.get("hasBannedMember").getAsBoolean());

        JsonArray matches = root.getAsJsonArray("matches");
        assertEquals(1, matches.size());
        assertEquals(92, matches.get(0).getAsJsonObject().get("score").getAsInt());
        assertEquals(2, matches.get(0).getAsJsonObject().getAsJsonArray("pros").size());
        assertEquals(1, root.getAsJsonArray("recentSessions").size());
        assertEquals(1, root.getAsJsonArray("notes").size());

        // 2. Complete Markdown report sections including v1.1.0 telemetry
        String md = DossierExporter.toMarkdown(data);
        assertTrue(md.contains("# TraceSentinel Forensic Dossier: SuspectPlayer"));
        assertTrue(md.contains("## Client Fingerprint & Biometrics"));
        assertTrue(md.contains("BRAND SPOOF DETECTED"));
        assertTrue(md.contains("73%"));
        assertTrue(md.contains("a1b2c3d4"));
        assertTrue(md.contains("PACK_FAST_APPLY"));
        assertTrue(md.contains("142 ms"));
        assertTrue(md.contains("HIGH_OVERHEAD"));
        assertTrue(md.contains("(CONFLICT "));
        assertTrue(md.contains("## Network & IP Intelligence"));
        assertTrue(md.contains("198.51.100.77"));
        assertTrue(md.contains("Compromised Server"));
        assertTrue(md.contains("## Alt Cluster"));
        assertTrue(md.contains("BannedAlt"));
        assertTrue(md.contains("## Correlated Accounts (1)"));
        assertTrue(md.contains("## Recent Sessions"));
        assertTrue(md.contains("## Notes"));
        assertTrue(md.contains("Escalated for ban evasion review."));

        // Format.parse helper
        assertEquals(Format.JSON, Format.parse("json"));
        assertEquals(Format.MARKDOWN, Format.parse("md"));
        assertEquals(Format.MARKDOWN, Format.parse("markdown"));
        assertEquals(Format.MARKDOWN, Format.parse(null));
    }

    @Test
    void dossierExportToFileWritesBothFormatsAndSanitizesPathTraversal(@TempDir Path tempDir) throws IOException {
        DossierData clean = sampleDossier("Normal_User-1");
        Path jsonPath = DossierExporter.exportToFile(tempDir, clean, Format.JSON);
        Path mdPath = DossierExporter.exportToFile(tempDir, clean, Format.MARKDOWN);

        assertTrue(Files.isRegularFile(jsonPath));
        assertTrue(Files.isRegularFile(mdPath));
        assertTrue(jsonPath.getFileName().toString().endsWith(".json"));
        assertTrue(mdPath.getFileName().toString().endsWith(".md"));
        assertTrue(JsonParser.parseString(Files.readString(jsonPath, StandardCharsets.UTF_8)).isJsonObject());
        assertTrue(Files.readString(mdPath, StandardCharsets.UTF_8).contains("# TraceSentinel Forensic Dossier:"));

        // Path traversal attack via nickname must stay strictly inside tempDir with sanitized filename
        DossierData malicious = sampleDossier("../../etc/passwd");
        Path exported = DossierExporter.exportToFile(tempDir, malicious, Format.JSON);
        Path normalizedDir = tempDir.toAbsolutePath().normalize();

        assertEquals(normalizedDir, exported.toAbsolutePath().normalize().getParent(),
                "Exported file must remain directly inside exportDir");
        String fileName = exported.getFileName().toString();
        assertFalse(fileName.contains(".."), "Filename must not contain '..': " + fileName);
        assertFalse(fileName.contains("/"));
        assertFalse(fileName.contains("\\"));
        assertTrue(Files.isRegularFile(exported));

        assertEquals("etc_passwd", DossierExporter.sanitizeFilename("../../etc/passwd"));
        assertEquals("unknown", DossierExporter.sanitizeFilename("...///"));
        assertEquals("unknown", DossierExporter.sanitizeFilename(""));
    }

    @Test
    void discordWebhookBuildsValidEmbedJsonIncludingV110AlertTypesAndNoOpsWhenDisabled() {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("Player", "SuspectPlayer");
        fields.put("Score", "92% (Confirmed Alt)");
        fields.put("Network", "Residential ISP · US/Seattle");

        AlertPayload payload = new AlertPayload(
                AlertType.BAN_EVASION,
                "Ban Evasion Alert",
                "SuspectPlayer matched banned account BannedAlt.",
                fields,
                0xFF3344,
                1_750_000_000_000L
        );

        String json = DiscordWebhookNotifier.buildEmbedJson(payload);
        JsonObject root = JsonParser.parseString(json).getAsJsonObject();
        assertEquals("TraceSentinel", root.get("username").getAsString());

        JsonArray embeds = root.getAsJsonArray("embeds");
        assertEquals(1, embeds.size());
        JsonObject embed = embeds.get(0).getAsJsonObject();
        assertEquals("Ban Evasion Alert", embed.get("title").getAsString());
        assertEquals("SuspectPlayer matched banned account BannedAlt.", embed.get("description").getAsString());
        assertEquals(0xFF3344, embed.get("color").getAsInt());
        assertTrue(embed.get("timestamp").getAsString().startsWith("2025-"));
        assertEquals("TraceSentinel · BAN_EVASION", embed.getAsJsonObject("footer").get("text").getAsString());

        JsonArray jsonFields = embed.getAsJsonArray("fields");
        assertEquals(3, jsonFields.size());
        assertEquals("Player", jsonFields.get(0).getAsJsonObject().get("name").getAsString());
        assertEquals("SuspectPlayer", jsonFields.get(0).getAsJsonObject().get("value").getAsString());
        assertTrue(jsonFields.get(0).getAsJsonObject().get("inline").getAsBoolean());

        // Verify all 3 new v1.1.0 AlertType values serialize cleanly
        for (AlertType newType : List.of(AlertType.GEO_RTT_MISMATCH, AlertType.NETWORK_SURGE, AlertType.BOT_HANDSHAKE)) {
            AlertPayload p = new AlertPayload(newType, "Title " + newType, "Desc", fields, 0xFFAA00, 1_750_000_000_000L);
            JsonObject e = JsonParser.parseString(DiscordWebhookNotifier.buildEmbedJson(p))
                    .getAsJsonObject().getAsJsonArray("embeds").get(0).getAsJsonObject();
            assertEquals("TraceSentinel · " + newType.name(), e.getAsJsonObject("footer").get("text").getAsString());
        }

        // Verify Discord embed field count (max 25) and title length (max 256) clamping
        Map<String, String> manyFields = new LinkedHashMap<>();
        for (int i = 0; i < 35; i++) {
            manyFields.put("Field" + i, "Value" + i);
        }
        AlertPayload oversized = new AlertPayload(
                AlertType.RAID_ACTIVATED,
                "X".repeat(300),
                "D".repeat(100),
                manyFields,
                0x112233,
                1_750_000_000_000L
        );
        JsonObject clampedEmbed = JsonParser.parseString(DiscordWebhookNotifier.buildEmbedJson(oversized))
                .getAsJsonObject().getAsJsonArray("embeds").get(0).getAsJsonObject();
        assertEquals(256, clampedEmbed.get("title").getAsString().length());
        assertTrue(clampedEmbed.get("title").getAsString().endsWith("..."));
        assertEquals(25, clampedEmbed.getAsJsonArray("fields").size());

        // Disabled / empty URL notifier must safely no-op
        Logger log = Logger.getLogger("WebhookTest");
        log.setLevel(Level.OFF);
        log.setUseParentHandlers(false);

        DiscordWebhookNotifier emptyNotifier = new DiscordWebhookNotifier("", EnumSet.allOf(AlertType.class), log);
        try {
            assertFalse(emptyNotifier.isEnabled());
            assertDoesNotThrow(() -> emptyNotifier.sendAlertAsync(payload));

            emptyNotifier.reconfigure("https://discord.com/api/webhooks/123/token", false, EnumSet.allOf(AlertType.class));
            assertFalse(emptyNotifier.isEnabled());
            assertDoesNotThrow(() -> emptyNotifier.sendAlertAsync(payload));

            emptyNotifier.reconfigure("not-a-valid-url", true, EnumSet.allOf(AlertType.class));
            assertFalse(emptyNotifier.isEnabled());
        } finally {
            emptyNotifier.shutdown();
        }
    }
}
