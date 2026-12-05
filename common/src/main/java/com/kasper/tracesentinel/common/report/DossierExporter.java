package com.kasper.tracesentinel.common.report;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import com.kasper.tracesentinel.common.storage.ForensicsStore;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Exports player forensic dossiers to structured JSON or GitHub-Flavored Markdown files
 * for incident response, ban appeals, and staff review.
 */
public final class DossierExporter {

    private static final Gson GSON = new GsonBuilder()
            .setPrettyPrinting()
            .disableHtmlEscaping()
            .create();

    private static final DateTimeFormatter FILE_TS_FMT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")
            .withZone(ZoneOffset.UTC);

    private static final DateTimeFormatter HUMAN_TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'")
            .withZone(ZoneOffset.UTC);

    public enum Format {
        JSON(".json"),
        MARKDOWN(".md");

        private final String extension;

        Format(String extension) {
            this.extension = extension;
        }

        public String extension() {
            return extension;
        }

        public static Format parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return MARKDOWN;
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "json" -> JSON;
                case "md", "markdown" -> MARKDOWN;
                default -> MARKDOWN;
            };
        }
    }

    public record DossierData(
            long generatedAtMs,
            String serverName,
            AltCorrelationEngine.ProfileView profile,
            IpIntelClassifier.IpIntelRecord lastIpIntel,
            Map<String, IpIntelClassifier.IpIntelRecord> ipIntelMap,
            List<AltCorrelationEngine.CorrelationResult> matches,
            AltCorrelationEngine.ClusterInfo cluster,
            List<ForensicsStore.SessionRecord> recentSessions,
            List<String> notes
    ) {
        public DossierData {
            Objects.requireNonNull(profile, "profile");
            generatedAtMs = generatedAtMs > 0L ? generatedAtMs : System.currentTimeMillis();
            serverName = (serverName == null || serverName.isBlank()) ? "TraceSentinel" : serverName.trim();
            ipIntelMap = ipIntelMap == null ? Map.of() : Map.copyOf(ipIntelMap);
            matches = matches == null ? List.of() : List.copyOf(matches);
            recentSessions = recentSessions == null ? List.of() : List.copyOf(recentSessions);
            notes = notes == null ? List.of() : List.copyOf(notes);
        }
    }

    private DossierExporter() {
    }

    public static String toJson(DossierData data) {
        Objects.requireNonNull(data, "data");
        AltCorrelationEngine.ProfileView p = data.profile();

        JsonObject root = new JsonObject();
        root.addProperty("schemaVersion", "1.0");
        root.addProperty("generator", "TraceSentinel");
        root.addProperty("server", data.serverName());
        root.addProperty("generatedAt", Instant.ofEpochMilli(data.generatedAtMs()).toString());
        root.addProperty("generatedAtMs", data.generatedAtMs());

        JsonObject profObj = new JsonObject();
        profObj.addProperty("uuid", p.uuid().toString());
        profObj.addProperty("lastName", p.lastName());
        profObj.add("knownNames", toStringArray(p.names()));
        profObj.addProperty("firstSeenMs", p.firstSeen());
        profObj.addProperty("lastSeenMs", p.lastSeen());
        profObj.addProperty("joins", p.joins());
        profObj.addProperty("accountCreatedAtMs", p.accountCreatedAt());
        profObj.addProperty("lastIp", p.lastIp());
        profObj.addProperty("brand", p.brand());
        profObj.addProperty("brandSpoofed", p.brandSpoofed());
        profObj.addProperty("protocol", p.proto());
        profObj.addProperty("hostnameRaw", p.hostnameRaw());
        profObj.addProperty("hostnameNorm", p.hostnameNorm());
        profObj.add("sessionMods", toStringArray(p.sessionModNamespaces()));
        profObj.add("lifetimeMods", toStringArray(p.lifetimeModNamespaces()));
        profObj.addProperty("locale", p.locale());
        profObj.addProperty("viewDistance", p.viewDistance());
        profObj.addProperty("skinParts", p.skinParts());
        profObj.addProperty("mainHand", p.mainHand());
        profObj.addProperty("particleVisibility", p.particleVisibility());
        profObj.addProperty("chatVisibility", p.chatVisibility());
        profObj.addProperty("chatColors", p.chatColors());
        profObj.addProperty("textFiltering", p.textFiltering());
        profObj.addProperty("allowsListing", p.allowsListing());
        profObj.addProperty("watched", p.watched());

        JsonObject bio = new JsonObject();
        bio.addProperty("sensitivityModePct", p.sensModePct());
        bio.addProperty("sensitivityRaw", p.sensRaw());
        bio.addProperty("confidence", p.sensConf());
        bio.addProperty("samples", p.sensSamples());
        bio.addProperty("stableSessions", p.sensStableSessions());
        profObj.add("biometrics", bio);

        JsonObject pack = new JsonObject();
        pack.addProperty("firstDownloadMs", p.firstPackDlMs());
        pack.addProperty("cachedTier", p.firstPackCachedTier());
        pack.addProperty("lastLoadMs", p.lastPackLoadMs());
        profObj.add("resourcePack", pack);

        JsonObject voice = new JsonObject();
        voice.addProperty("installed", p.voiceInstalled());
        voice.addProperty("connected", p.voiceConnected());
        voice.addProperty("disabled", p.voiceDisabled());
        profObj.add("voiceChat", voice);

        JsonObject ban = new JsonObject();
        ban.addProperty("active", p.activeBan());
        ban.addProperty("reason", p.activeBanReason());
        profObj.add("ban", ban);

        JsonArray ipsArr = new JsonArray();
        for (String ip : p.allKnownIps()) {
            JsonObject ipObj = new JsonObject();
            ipObj.addProperty("ip", ip);
            AltCorrelationEngine.IpUsage usage = p.ips().get(ip);
            if (usage != null) {
                ipObj.addProperty("firstSeenMs", usage.firstSeen());
                ipObj.addProperty("lastSeenMs", usage.lastSeen());
                ipObj.addProperty("hits", usage.hits());
            }
            IpIntelClassifier.IpIntelRecord intel = resolveIntel(data, ip);
            if (intel != null) {
                ipObj.addProperty("country", intel.country());
                ipObj.addProperty("city", intel.city());
                ipObj.addProperty("asn", intel.asn());
                ipObj.addProperty("org", intel.org());
                ipObj.addProperty("rdns", intel.rdns());
                ipObj.addProperty("netClass", intel.netClass().name());
                ipObj.addProperty("proxy", intel.proxy());
                ipObj.addProperty("hosting", intel.hosting());
                ipObj.addProperty("mobile", intel.mobile());
            }
            ipsArr.add(ipObj);
        }
        profObj.add("ips", ipsArr);
        root.add("profile", profObj);

        if (data.cluster() != null) {
            AltCorrelationEngine.ClusterInfo cl = data.cluster();
            JsonObject clObj = new JsonObject();
            clObj.addProperty("size", cl.members().size());
            clObj.addProperty("maxEdgeScore", cl.maxEdgeScore());
            clObj.addProperty("hasBannedMember", cl.hasBannedMember());
            clObj.addProperty("hasWatchedMember", cl.hasWatchedMember());
            clObj.add("bannedNames", toStringArray(cl.bannedNames()));
            JsonArray memberIds = new JsonArray();
            for (UUID uid : cl.members()) {
                memberIds.add(uid.toString());
            }
            clObj.add("members", memberIds);
            root.add("cluster", clObj);
        }

        JsonArray matchesArr = new JsonArray();
        for (AltCorrelationEngine.CorrelationResult m : data.matches()) {
            JsonObject mObj = new JsonObject();
            mObj.addProperty("uuid", m.otherUuid().toString());
            mObj.addProperty("name", m.otherName());
            mObj.addProperty("score", m.score());
            mObj.addProperty("tier", m.tier().name());
            mObj.addProperty("hardLinked", m.hardLinked());
            mObj.addProperty("coOnlineSeparated", m.coOnlineSeparated());
            mObj.addProperty("sameIp", m.sameIp());
            mObj.addProperty("sameSubnet", m.sameSubnet());
            mObj.addProperty("sameNonDefaultSens", m.sameNonDefaultSens());
            mObj.addProperty("otherBanned", m.otherBanned());
            mObj.add("pros", toEvidenceArray(m.pros()));
            mObj.add("contras", toEvidenceArray(m.contras()));
            matchesArr.add(mObj);
        }
        root.add("matches", matchesArr);

        JsonArray sessionsArr = new JsonArray();
        for (ForensicsStore.SessionRecord s : data.recentSessions()) {
            JsonObject sObj = new JsonObject();
            sObj.addProperty("id", s.id());
            sObj.addProperty("ip", s.ip());
            sObj.addProperty("joinTs", s.joinTs());
            sObj.addProperty("quitTs", s.quitTs());
            sObj.addProperty("activeSec", s.activeSec());
            sObj.addProperty("brand", s.brand());
            sObj.addProperty("protocol", s.proto());
            sObj.addProperty("hostnameRaw", s.hostnameRaw());
            sObj.add("modNamespaces", toStringArray(s.modNamespaces()));
            sObj.addProperty("sensPct", s.sensPct());
            sObj.addProperty("packDlMs", s.packDlMs());
            sessionsArr.add(sObj);
        }
        root.add("recentSessions", sessionsArr);
        root.add("notes", toStringArray(data.notes()));

        return GSON.toJson(root);
    }

    public static String toMarkdown(DossierData data) {
        Objects.requireNonNull(data, "data");
        AltCorrelationEngine.ProfileView p = data.profile();
        StringBuilder sb = new StringBuilder(2048);

        sb.append("# TraceSentinel Forensic Dossier: ").append(escapeInline(p.lastName().isEmpty() ? p.uuid().toString() : p.lastName())).append("\n\n");
        sb.append("| Field | Value |\n");
        sb.append("| --- | --- |\n");
        sb.append("| Server | ").append(escapeCell(data.serverName())).append(" |\n");
        sb.append("| Generated | ").append(HUMAN_TS_FMT.format(Instant.ofEpochMilli(data.generatedAtMs()))).append(" |\n");
        sb.append("| UUID | `").append(p.uuid()).append("` |\n");
        sb.append("| Known Names | ").append(p.names().isEmpty() ? "—" : escapeCell(String.join(", ", p.names()))).append(" |\n");
        sb.append("| First Seen | ").append(formatEpoch(p.firstSeen())).append(" |\n");
        sb.append("| Last Seen | ").append(formatEpoch(p.lastSeen())).append(" |\n");
        sb.append("| Total Joins | ").append(p.joins()).append(" |\n");
        sb.append("| Active Ban | ").append(p.activeBan() ? ("YES (" + escapeCell(p.activeBanReason()) + ")") : "No").append(" |\n");
        sb.append("| Watchlist | ").append(p.watched() ? "Flagged" : "Clean").append(" |\n\n");

        sb.append("## Client Fingerprint & Biometrics\n\n");
        sb.append("- **Client Brand:** `").append(escapeInline(p.brand().isEmpty() ? "unknown" : p.brand())).append("`")
                .append(p.brandSpoofed() ? " **(BRAND SPOOF DETECTED)**" : "").append("\n");
        sb.append("- **Protocol:** ").append(p.proto() > 0 ? p.proto() : "unknown").append("\n");
        sb.append("- **Handshake Address:** `").append(escapeInline(p.hostnameRaw().isEmpty() ? "unknown" : p.hostnameRaw())).append("`\n");
        sb.append("- **Locale / View Distance / Hand:** ")
                .append(escapeInline(p.locale().isEmpty() ? "—" : p.locale()))
                .append(" / ").append(p.viewDistance() > 0 ? p.viewDistance() : "—")
                .append(" / ").append(escapeInline(p.mainHand().isEmpty() ? "—" : p.mainHand())).append("\n");
        sb.append("- **Skin Bitmask:** ").append(p.skinParts() >= 0 ? ("`0x" + Integer.toHexString(p.skinParts()) + "`") : "—").append("\n");
        sb.append("- **Mouse Sensitivity (ML):** ");
        if (p.sensModePct() >= 0) {
            sb.append(p.sensModePct()).append("% (raw ")
                    .append(String.format(Locale.ROOT, "%.1f%%", p.sensRaw()))
                    .append(", conf ").append(String.format(Locale.ROOT, "%.2f", p.sensConf()))
                    .append(", samples ").append(p.sensSamples()).append(")\n");
        } else {
            sb.append("Insufficient samples\n");
        }
        sb.append("- **Resource Pack First DL:** ")
                .append(p.firstPackDlMs() >= 0 ? (p.firstPackDlMs() + " ms" + (p.firstPackCachedTier().isEmpty() ? "" : " [" + p.firstPackCachedTier() + "]")) : "—")
                .append("\n");
        sb.append("- **Simple Voice Chat:** ")
                .append(p.voiceInstalled() ? (p.voiceDisabled() ? "Installed (Disabled)" : (p.voiceConnected() ? "Connected" : "Installed")) : "Not Installed")
                .append("\n");
        sb.append("- **Mod Namespaces (").append(p.effectiveMods().size()).append("):** ")
                .append(p.effectiveMods().isEmpty() ? "None" : ("`" + escapeInline(String.join(", ", p.effectiveMods())) + "`"))
                .append("\n\n");

        sb.append("## Network & IP Intelligence\n\n");
        sb.append("| IP Address | Hits | Location | Provider | Network Class | Flags |\n");
        sb.append("| --- | ---: | --- | --- | --- | --- |\n");
        for (String ip : p.allKnownIps()) {
            AltCorrelationEngine.IpUsage usage = p.ips().get(ip);
            IpIntelClassifier.IpIntelRecord intel = resolveIntel(data, ip);
            String hitsStr = usage != null ? String.valueOf(usage.hits()) : "—";
            String loc = intel != null ? IpIntelClassifier.formatLocation(intel.country(), intel.city()) : "—";
            String prov = intel != null ? IpIntelClassifier.formatProvider(intel.asn(), intel.org()) : "—";
            String netCls = intel != null ? intel.netClass().displayEn() : "Unknown";
            String flags = formatIntelFlags(intel);
            sb.append("| `").append(escapeCell(ip)).append("` | ")
                    .append(hitsStr).append(" | ")
                    .append(escapeCell(loc)).append(" | ")
                    .append(escapeCell(prov)).append(" | ")
                    .append(escapeCell(netCls)).append(" | ")
                    .append(flags).append(" |\n");
        }
        sb.append("\n");

        if (data.cluster() != null && data.cluster().members().size() > 1) {
            AltCorrelationEngine.ClusterInfo cl = data.cluster();
            sb.append("## Alt Cluster\n\n");
            sb.append("- **Cluster Size:** ").append(cl.members().size()).append(" accounts\n");
            sb.append("- **Max Edge Score:** ").append(cl.maxEdgeScore()).append("%\n");
            sb.append("- **Banned Members:** ")
                    .append(cl.hasBannedMember() ? escapeInline(String.join(", ", cl.bannedNames())) : "None")
                    .append("\n\n");
        }

        sb.append("## Correlated Accounts (").append(data.matches().size()).append(")\n\n");
        if (data.matches().isEmpty()) {
            sb.append("_No correlated accounts found._\n\n");
        } else {
            sb.append("| Account | Score | Tier | Banned | Flags |\n");
            sb.append("| --- | ---: | --- | --- | --- |\n");
            for (AltCorrelationEngine.CorrelationResult m : data.matches()) {
                List<String> tags = new java.util.ArrayList<>();
                if (m.hardLinked()) {
                    tags.add("HARD_LINK");
                }
                if (m.coOnlineSeparated()) {
                    tags.add("CO_ONLINE");
                }
                if (m.sameIp()) {
                    tags.add("SAME_IP");
                }
                if (m.sameSubnet()) {
                    tags.add("SUBNET");
                }
                if (m.sameNonDefaultSens()) {
                    tags.add("MOUSE_SENS");
                }
                sb.append("| ").append(escapeCell(m.otherName())).append(" | ")
                        .append(m.score()).append("% | ")
                        .append(escapeCell(m.tier().labelEn())).append(" | ")
                        .append(m.otherBanned() ? "YES" : "No").append(" | ")
                        .append(tags.isEmpty() ? "—" : String.join(", ", tags)).append(" |\n");
            }
            sb.append("\n");
            for (AltCorrelationEngine.CorrelationResult m : data.matches()) {
                sb.append("### ").append(escapeInline(m.otherName()))
                        .append(" (`").append(m.otherUuid()).append("`) — ")
                        .append(m.score()).append("% (").append(m.tier().labelEn()).append(")\n\n");
                for (AltCorrelationEngine.EvidenceItem pro : m.pros()) {
                    sb.append("- **+").append(pro.points()).append("** [").append(escapeInline(pro.category()))
                            .append("] ").append(escapeInline(pro.detail())).append("\n");
                }
                for (AltCorrelationEngine.EvidenceItem con : m.contras()) {
                    sb.append("- **").append(con.points()).append("** [").append(escapeInline(con.category()))
                            .append("] ").append(escapeInline(con.detail())).append("\n");
                }
                sb.append("\n");
            }
        }

        if (!data.recentSessions().isEmpty()) {
            sb.append("## Recent Sessions\n\n");
            sb.append("| Join (UTC) | Active (s) | IP | Brand | Proto | Sens |\n");
            sb.append("| --- | ---: | --- | --- | ---: | --- |\n");
            for (ForensicsStore.SessionRecord s : data.recentSessions()) {
                sb.append("| ").append(formatEpoch(s.joinTs())).append(" | ")
                        .append(s.activeSec()).append(" | `")
                        .append(escapeCell(s.ip())).append("` | ")
                        .append(escapeCell(s.brand())).append(" | ")
                        .append(s.proto()).append(" | ")
                        .append(s.sensPct() >= 0 ? (s.sensPct() + "%") : "—").append(" |\n");
            }
            sb.append("\n");
        }

        if (!data.notes().isEmpty()) {
            sb.append("## Notes\n\n");
            for (String note : data.notes()) {
                sb.append("- ").append(escapeInline(note)).append("\n");
            }
            sb.append("\n");
        }

        return sb.toString();
    }

    /**
     * Writes the serialized dossier to {@code exportDir} with strict filename sanitization
     * and path-traversal protection.
     */
    public static Path exportToFile(Path exportDir, DossierData data, Format format) throws IOException {
        Objects.requireNonNull(exportDir, "exportDir");
        Objects.requireNonNull(data, "data");
        Format fmt = format != null ? format : Format.MARKDOWN;

        Path normalizedDir = exportDir.toAbsolutePath().normalize();
        Files.createDirectories(normalizedDir);

        String rawName = data.profile().lastName().isEmpty()
                ? data.profile().uuid().toString()
                : data.profile().lastName();
        String safeName = sanitizeFilename(rawName);
        String ts = FILE_TS_FMT.format(Instant.ofEpochMilli(data.generatedAtMs()));
        String filename = "dossier-" + safeName + "-" + ts + fmt.extension();

        Path target = normalizedDir.resolve(filename).normalize();
        if (!target.startsWith(normalizedDir)) {
            throw new IOException("Refused unsafe dossier export path: " + filename);
        }

        String content = fmt == Format.JSON ? toJson(data) : toMarkdown(data);
        Files.writeString(target, content, StandardCharsets.UTF_8);
        return target;
    }

    public static String sanitizeFilename(String raw) {
        if (raw == null || raw.isBlank()) {
            return "unknown";
        }
        StringBuilder sb = new StringBuilder(32);
        for (int i = 0; i < raw.length() && sb.length() < 32; i++) {
            char c = raw.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
                sb.append(c);
            } else {
                sb.append('_');
            }
        }
        String out = sb.toString().replaceAll("^_+|_+$", "");
        return out.isEmpty() ? "unknown" : out;
    }

    private static IpIntelClassifier.IpIntelRecord resolveIntel(DossierData data, String ip) {
        IpIntelClassifier.IpIntelRecord intel = data.ipIntelMap().get(ip);
        if (intel != null) {
            return intel;
        }
        if (data.lastIpIntel() != null && ip.equalsIgnoreCase(data.lastIpIntel().ip())) {
            return data.lastIpIntel();
        }
        return null;
    }

    private static JsonArray toStringArray(Iterable<String> items) {
        JsonArray arr = new JsonArray();
        if (items != null) {
            for (String item : items) {
                if (item != null) {
                    arr.add(item);
                }
            }
        }
        return arr;
    }

    private static JsonArray toEvidenceArray(List<AltCorrelationEngine.EvidenceItem> items) {
        JsonArray arr = new JsonArray();
        if (items != null) {
            for (AltCorrelationEngine.EvidenceItem ev : items) {
                JsonObject obj = new JsonObject();
                obj.addProperty("code", ev.code());
                obj.addProperty("category", ev.category());
                obj.addProperty("detail", ev.detail());
                obj.addProperty("points", ev.points());
                arr.add(obj);
            }
        }
        return arr;
    }

    private static String formatEpoch(long epochMs) {
        return epochMs > 0L ? HUMAN_TS_FMT.format(Instant.ofEpochMilli(epochMs)) : "—";
    }

    private static String formatIntelFlags(IpIntelClassifier.IpIntelRecord intel) {
        if (intel == null) {
            return "—";
        }
        List<String> flags = new java.util.ArrayList<>();
        if (intel.proxy()) {
            flags.add("PROXY");
        }
        if (intel.hosting()) {
            flags.add("HOSTING");
        }
        if (intel.mobile()) {
            flags.add("MOBILE");
        }
        return flags.isEmpty() ? "Clean" : String.join(", ", flags);
    }

    private static String escapeCell(String s) {
        if (s == null || s.isEmpty()) {
            return "—";
        }
        return s.replace("\r", " ").replace("\n", " ").replace("|", "\\|").trim();
    }

    private static String escapeInline(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        return s.replace("\r", " ").replace("\n", " ").replace("`", "'").trim();
    }
}
