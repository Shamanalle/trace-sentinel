package com.kasper.tracesentinel.common;

import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine.ConfidenceTier;
import com.kasper.tracesentinel.common.ip.AsnRules;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.GeoRttStatus;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier.NetClass;
import com.kasper.tracesentinel.common.ip.RdnsCityRules;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import static org.junit.jupiter.api.Assertions.*;

class BrandLeakAndI18nTest {

    private static final byte[] PNG_MAGIC = new byte[]{
            (byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
    };

    private static final Set<String> EXCLUDED_DIRS = Set.of(
            "reference", ".git", "build", ".gradle", ".idea"
    );

    private static final Set<String> EXCLUDED_ROOT_FILES = Set.of(
            "AGENTS.md", "PROMPT.md"
    );

    private static final Set<String> TEXT_EXTENSIONS = Set.of(
            ".java", ".yml", ".yaml", ".json", ".md", ".txt", ".gradle", ".properties", ".xml", ".sh", ".bat"
    );

    private static Path resolveRepoRoot() {
        Path cur = Path.of("").toAbsolutePath().normalize();
        while (cur != null) {
            if (Files.isRegularFile(cur.resolve("settings.gradle"))
                    && Files.isDirectory(cur.resolve("bukkit"))
                    && Files.isDirectory(cur.resolve("common"))) {
                return cur;
            }
            cur = cur.getParent();
        }
        fail("Could not locate TraceSentinel repository root from " + Path.of("").toAbsolutePath());
        return null;
    }

    @Test
    void zeroBrandLeaksAcrossRepositoryAndZeroBukkitImportsInCommon() throws IOException {
        Path root = resolveRepoRoot();

        // Construct forbidden legacy tokens dynamically so this test file contains zero literal leaks
        List<String> forbiddenBrands = List.of(
                "adr" + "asteya",
                "adr" + "esteya",
                "ru." + "adr",
                "gni" + "da"
        );
        String bukkitPkg = "org." + "bukkit";
        String paperPkg = "io." + "papermc";

        List<String> violations = new ArrayList<>();

        try (Stream<Path> walk = Files.walk(root)) {
            List<Path> files = walk
                    .filter(Files::isRegularFile)
                    .filter(p -> !isExcluded(root, p))
                    .toList();

            assertFalse(files.isEmpty(), "Repository file scan unexpectedly found 0 files");

            for (Path file : files) {
                if (!isTextFile(file)) {
                    continue;
                }
                String content = Files.readString(file, StandardCharsets.UTF_8);
                String lower = content.toLowerCase(Locale.ROOT);
                Path rel = root.relativize(file);

                for (String token : forbiddenBrands) {
                    if (lower.contains(token)) {
                        violations.add("Brand leak '" + token + "' in " + rel);
                    }
                }

                // Zero Bukkit/Paper imports inside common/src/
                String relUnix = rel.toString().replace('\\', '/');
                if (relUnix.startsWith("common/src/") && relUnix.endsWith(".java")) {
                    if (content.contains("import " + bukkitPkg) || content.contains("import " + paperPkg)) {
                        violations.add("Forbidden Bukkit/Paper import in :common file " + relUnix);
                    }
                }
            }
        }

        assertTrue(violations.isEmpty(), "Found brand leaks or forbidden imports:\n" + String.join("\n", violations));
    }

    @Test
    void i18nParityAndEveryReferencedBukkitLangKeyExistsInBothLocales() throws IOException {
        Path root = resolveRepoRoot();
        Path enPath = root.resolve("bukkit/src/main/resources/lang/en_US.yml");
        Path ruPath = root.resolve("bukkit/src/main/resources/lang/ru_RU.yml");

        assertTrue(Files.isRegularFile(enPath), "Missing en_US.yml");
        assertTrue(Files.isRegularFile(ruPath), "Missing ru_RU.yml");

        Map<String, String> en = loadFlattenedYaml(enPath);
        Map<String, String> ru = loadFlattenedYaml(ruPath);

        assertFalse(en.isEmpty(), "en_US.yml parsed empty");
        assertFalse(ru.isEmpty(), "ru_RU.yml parsed empty");

        // 1. 100% key set parity
        Set<String> missingInRu = new TreeSet<>(en.keySet());
        missingInRu.removeAll(ru.keySet());
        Set<String> extraInRu = new TreeSet<>(ru.keySet());
        extraInRu.removeAll(en.keySet());

        assertTrue(missingInRu.isEmpty(), "Keys present in en_US.yml but missing in ru_RU.yml: " + missingInRu);
        assertTrue(extraInRu.isEmpty(), "Keys present in ru_RU.yml but missing in en_US.yml: " + extraInRu);

        // 2. Non-blank values & 100% {placeholder} parity per key
        Pattern phPattern = Pattern.compile("\\{([a-zA-Z0-9_.-]+)}");
        List<String> phMismatches = new ArrayList<>();
        for (String key : en.keySet()) {
            String enVal = en.get(key);
            String ruVal = ru.get(key);
            assertNotNull(enVal, "Null en_US value for " + key);
            assertNotNull(ruVal, "Null ru_RU value for " + key);
            assertFalse(enVal.isBlank(), "Blank en_US value for " + key);
            assertFalse(ruVal.isBlank(), "Blank ru_RU value for " + key);

            Set<String> enPh = extractPlaceholders(phPattern, enVal);
            Set<String> ruPh = extractPlaceholders(phPattern, ruVal);
            if (!enPh.equals(ruPh)) {
                phMismatches.add(key + ": en=" + enPh + " vs ru=" + ruPh);
            }
        }
        assertTrue(phMismatches.isEmpty(), "Placeholder mismatches between en_US and ru_RU:\n" + String.join("\n", phMismatches));

        // 3. Every lang key referenced in bukkit/src/main/java exists in both en_US.yml and ru_RU.yml
        Pattern callPattern = Pattern.compile(
                "(?:lang|langManager)\\.(?:raw|format|text|hasKey)\\s*\\(\\s*\"([a-z0-9_.-]+)\"",
                Pattern.MULTILINE
        );
        Set<String> referencedKeys = new TreeSet<>();
        Path bukkitJava = root.resolve("bukkit/src/main/java");
        try (Stream<Path> walk = Files.walk(bukkitJava)) {
            for (Path javaFile : walk.filter(p -> Files.isRegularFile(p) && p.toString().endsWith(".java")).toList()) {
                String src = Files.readString(javaFile, StandardCharsets.UTF_8);
                Matcher m = callPattern.matcher(src);
                while (m.find()) {
                    referencedKeys.add(m.group(1));
                }
            }
        }

        // Also include dynamic enum-driven keys
        for (NetClass nc : NetClass.values()) {
            referencedKeys.add(nc.i18nKey());
        }
        for (GeoRttStatus status : GeoRttStatus.values()) {
            referencedKeys.add(status.i18nKey());
        }
        for (ConfidenceTier tier : ConfidenceTier.values()) {
            referencedKeys.add(tier.i18nKey());
        }
        referencedKeys.addAll(List.of("watch-action.alert", "watch-action.mute", "watch-action.kick"));

        assertTrue(referencedKeys.size() >= 150,
                "Expected >= 150 referenced i18n keys in bukkit/src/main/java, found " + referencedKeys.size());

        List<String> missingRefs = new ArrayList<>();
        for (String key : referencedKeys) {
            if (!en.containsKey(key) || !ru.containsKey(key)) {
                missingRefs.add(key);
            }
        }
        assertTrue(missingRefs.isEmpty(), "Referenced lang keys missing from translation files: " + missingRefs);
    }

    @Test
    void asnRulesYamlParsesCleanlyAndCoversUsEuApacCis() throws IOException {
        Path root = resolveRepoRoot();
        Path asnPath = root.resolve("common/src/main/resources/asn-rules.yml");
        assertTrue(Files.isRegularFile(asnPath), "Missing common/src/main/resources/asn-rules.yml");

        AsnRules rules = AsnRules.load(asnPath);
        assertFalse(rules.hostingVpnAsns().isEmpty());
        assertFalse(rules.mobileCgnatAsns().isEmpty());
        assertFalse(rules.dynamicResidentialAsns().isEmpty());
        assertFalse(rules.hostingKeywords().isEmpty());

        // Representative global regional coverage (US / EU / APAC / CIS)
        assertTrue(rules.mobileCgnatAsns().contains("AS21928"), "Missing US T-Mobile");
        assertTrue(rules.mobileCgnatAsns().contains("AS3209"), "Missing EU Vodafone");
        assertTrue(rules.mobileCgnatAsns().contains("AS55836"), "Missing APAC Reliance Jio");
        assertTrue(rules.mobileCgnatAsns().contains("AS25159"), "Missing CIS MegaFon");

        assertTrue(rules.dynamicResidentialAsns().contains("AS7922"), "Missing US Comcast");
        assertTrue(rules.dynamicResidentialAsns().contains("AS3320"), "Missing EU Deutsche Telekom");
        assertTrue(rules.dynamicResidentialAsns().contains("AS4713"), "Missing APAC NTT");
        assertTrue(rules.dynamicResidentialAsns().contains("AS12389"), "Missing CIS Rostelecom");

        assertTrue(rules.hostingVpnAsns().contains("AS16509"), "Missing AWS");
        assertTrue(rules.hostingVpnAsns().contains("AS24940"), "Missing Hetzner");
        assertTrue(rules.hostingVpnAsns().contains("AS13335"), "Missing Cloudflare WARP");
        assertTrue(rules.hostingVpnAsns().contains("AS39351"), "Missing Mullvad");
        assertTrue(rules.hostingVpnAsns().contains("AS49505"), "Missing Selectel");
        assertTrue(rules.hostingVpnAsns().contains("AS60729"), "Missing Tor exit ASN AS60729");
        assertTrue(rules.hostingVpnAsns().contains("AS197540"), "Missing netcup AS197540");
    }

    @Test
    void rdnsCitiesYamlParsesCleanlyAndCoversGlobalRegions() throws IOException {
        Path root = resolveRepoRoot();
        Path rdnsPath = root.resolve("common/src/main/resources/rdns-cities.yml");
        assertTrue(Files.isRegularFile(rdnsPath), "Missing common/src/main/resources/rdns-cities.yml");

        RdnsCityRules rules = RdnsCityRules.load(rdnsPath);
        assertFalse(rules.ignoredPrefixes().isEmpty());
        assertFalse(rules.fullCityTokens().isEmpty());
        assertTrue(rules.scopedShortCodeGroups().size() >= 4,
                "Expected >= 4 regional scoped short code groups (US/EU/APAC/CIS)");
        assertEquals("Seattle", rules.inferCity("c-73-15-44-8.hsd1.sea.comcast.net", AsnRules.defaultRules()));
        assertEquals("Frankfurt", rules.inferCity("dsl-fra02.vodafone.de", AsnRules.defaultRules()));
        assertEquals("Tokyo", rules.inferCity("user-tyo01.ocn.ne.jp", AsnRules.defaultRules()));
        assertEquals("Yekaterinburg", rules.inferCity("95-165-44-2-ekb01.broadband.rostelecom.ru", AsnRules.defaultRules()));
    }

    @Test
    void strictBmpOnlyAndZeroVariationSelector16InJavaAndResources() throws IOException {
        Path root = resolveRepoRoot();
        List<Path> rootsToScan = List.of(
                root.resolve("common/src"),
                root.resolve("bukkit/src")
        );
        List<String> violations = new ArrayList<>();
        for (Path scanRoot : rootsToScan) {
            try (Stream<Path> walk = Files.walk(scanRoot)) {
                for (Path file : walk.filter(Files::isRegularFile).toList()) {
                    String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
                    if (!(name.endsWith(".java") || name.endsWith(".yml") || name.endsWith(".yaml")
                            || name.endsWith(".properties"))) {
                        continue;
                    }
                    String content = Files.readString(file, StandardCharsets.UTF_8);
                    for (int i = 0; i < content.length(); ) {
                        int cp = content.codePointAt(i);
                        if (cp > 0xFFFF || cp == 0xFE0F) {
                            Path rel = root.relativize(file);
                            violations.add(String.format(Locale.ROOT, "%s offset %d: U+%04X", rel, i, cp));
                            break;
                        }
                        i += Character.charCount(cp);
                    }
                }
            }
        }
        assertTrue(violations.isEmpty(),
                "Found non-BMP (>U+FFFF) or variation-selector U+FE0F characters in Java/resources:\n"
                        + String.join("\n", violations));
    }

    @Test
    void changelogAdheresToPlayerFacingStandard() throws IOException {
        Path root = resolveRepoRoot();
        Path changelogPath = root.resolve("CHANGELOG.md");
        assertTrue(Files.isRegularFile(changelogPath), "Missing CHANGELOG.md");

        String content = Files.readString(changelogPath, StandardCharsets.UTF_8);
        assertTrue(content.contains("## [1.1.1]"), "CHANGELOG.md must contain ## [1.1.1]");
        assertTrue(content.contains("## [1.1.0]"), "CHANGELOG.md must contain ## [1.1.0]");
        assertTrue(content.contains("## [1.0.0]"), "CHANGELOG.md must contain ## [1.0.0]");

        // Forbidden internal class names, config keys, algorithm jargon, test/CI terms per CLAUDE.md
        List<String> forbiddenTechnicalTerms = List.of(
                "MouseSensitivityAnalyzer",
                "AltCorrelationEngine",
                "IpIntelClassifier",
                "RdnsCityRules",
                "NetworkSurgeTracker",
                "ForensicsStore",
                "AntiRaidCore",
                "AntiRaidManager",
                "FingerprintCollector",
                "DossierExporter",
                "DiscordWebhookNotifier",
                "LangManager",
                "ChatUi",
                "op-only-forensics",
                "asn-rules.yml",
                "rdns-cities.yml",
                "pack-anomaly",
                "geo-rtt",
                "proxycheck",
                "Haversine",
                "PRAGMA",
                "ALTER TABLE",
                "inlierRate",
                "ArrayBlockingQueue",
                "token bucket",
                "ring buffer",
                "2^(1/3)",
                "JUnit",
                "shadowJar",
                "GitHub Actions",
                "Gradle",
                "Co-Authored-By"
        );

        String lower = content.toLowerCase(Locale.ROOT);
        List<String> hits = new ArrayList<>();
        for (String term : forbiddenTechnicalTerms) {
            if (lower.contains(term.toLowerCase(Locale.ROOT))) {
                hits.add(term);
            }
        }
        assertTrue(hits.isEmpty(), "CHANGELOG.md contains forbidden internal/technical terms: " + hits);
    }

    @Test
    void readmeImagesExistAndHaveValidPngMagicBytes() throws IOException {
        Path root = resolveRepoRoot();
        String readmeEn = Files.readString(root.resolve("README.md"), StandardCharsets.UTF_8);
        String readmeRu = Files.readString(root.resolve("README.ru.md"), StandardCharsets.UTF_8);

        assertTrue(readmeEn.contains("docs/images/social-preview.png"), "README.md must reference docs/images/social-preview.png");
        assertTrue(readmeRu.contains("docs/images/social-preview.png"), "README.ru.md must reference docs/images/social-preview.png");

        List<String> expectedImages = List.of(
                "docs/images/social-preview.png",
                "docs/images/icon.png",
                "docs/images/screen-profile.png",
                "docs/images/screen-compare.png",
                "docs/images/screen-antiraid.png"
        );

        for (String relImg : expectedImages) {
            Path imgPath = root.resolve(relImg);
            assertTrue(Files.isRegularFile(imgPath), "Missing image file: " + relImg);
            if (!relImg.endsWith("icon.png")) {
                assertTrue(readmeEn.contains(relImg), "README.md must reference " + relImg);
                assertTrue(readmeRu.contains(relImg), "README.ru.md must reference " + relImg);
            }
            byte[] bytes = Files.readAllBytes(imgPath);
            assertTrue(bytes.length > 1024, "Image file looks truncated: " + relImg + " (" + bytes.length + " bytes)");

            for (int i = 0; i < PNG_MAGIC.length; i++) {
                assertEquals(PNG_MAGIC[i], bytes[i],
                        "Invalid PNG magic byte #" + i + " in " + relImg);
            }
        }

        // Ensure no stale references to removed placeholder showcase cards remain in docs
        for (String docPath : List.of("README.md", "README.ru.md", "docs/modrinth.md", "docs/hangar.md", "docs/curseforge-plugin.html")) {
            String text = Files.readString(root.resolve(docPath), StandardCharsets.UTF_8);
            assertFalse(text.contains("showcase-"), "Stale AI showcase image reference in " + docPath);
        }
    }

    private static boolean isExcluded(Path root, Path file) {
        Path rel = root.relativize(file);
        if (rel.getNameCount() == 1 && EXCLUDED_ROOT_FILES.contains(rel.getFileName().toString())) {
            return true;
        }
        for (Path part : rel) {
            if (EXCLUDED_DIRS.contains(part.toString())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isTextFile(Path file) {
        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.equals("license") || name.equals("gradlew") || name.equals(".gitignore")) {
            return true;
        }
        int dot = name.lastIndexOf('.');
        return dot >= 0 && TEXT_EXTENSIONS.contains(name.substring(dot));
    }

    private static Map<String, String> loadFlattenedYaml(Path path) throws IOException {
        LoaderOptions opts = new LoaderOptions();
        opts.setAllowDuplicateKeys(false);
        Yaml yaml = new Yaml(new SafeConstructor(opts));
        Object loaded;
        try (InputStream in = Files.newInputStream(path)) {
            loaded = yaml.load(in);
        }
        assertInstanceOf(Map.class, loaded, "YAML root must be a mapping: " + path);
        Map<String, String> out = new LinkedHashMap<>();
        flattenMap("", (Map<?, ?>) loaded, out);
        return out;
    }

    private static void flattenMap(String prefix, Map<?, ?> map, Map<String, String> out) {
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            String key = String.valueOf(entry.getKey());
            String fullKey = prefix.isEmpty() ? key : (prefix + "." + key);
            Object val = entry.getValue();
            if (val instanceof Map<?, ?> nested) {
                flattenMap(fullKey, nested, out);
            } else if (val != null) {
                out.put(fullKey, String.valueOf(val));
            }
        }
    }

    private static Set<String> extractPlaceholders(Pattern pattern, String text) {
        Set<String> set = new LinkedHashSet<>();
        Matcher m = pattern.matcher(text);
        while (m.find()) {
            set.add(m.group(1));
        }
        return set;
    }
}
