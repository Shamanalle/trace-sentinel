package com.kasper.tracesentinel.common.ip;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Immutable reverse-DNS ISP branch-city parser ruleset loaded from {@code rdns-cities.yml}.
 *
 * <p>Short 2-4 letter branch/IATA codes only match when the reverse-DNS hostname belongs to a
 * matching regional ISP domain marker, and hostnames matching hosting/VPN indicators are always
 * skipped so datacenter nodes never masquerade as residential cities.
 */
public final class RdnsCityRules {

    private static final String BUNDLED_RESOURCE = "/rdns-cities.yml";
    private static volatile RdnsCityRules defaultInstance;

    public record ScopedShortCodeGroup(
            String name,
            List<String> domainMarkers,
            Map<String, String> codes
    ) {
        public ScopedShortCodeGroup {
            name = name == null ? "" : name.trim();
            domainMarkers = domainMarkers == null ? List.of() : List.copyOf(domainMarkers);
            codes = codes == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(codes));
        }

        public boolean matchesDomain(String lowRdns) {
            if (lowRdns == null || lowRdns.isEmpty()) {
                return false;
            }
            for (String marker : domainMarkers) {
                if (marker.startsWith(".")) {
                    if (lowRdns.endsWith(marker)) {
                        return true;
                    }
                } else if (lowRdns.contains(marker)) {
                    return true;
                }
            }
            return false;
        }
    }

    private final Set<String> ignoredPrefixes;
    private final Map<String, String> fullCityTokens;
    private final List<ScopedShortCodeGroup> scopedShortCodeGroups;
    private final Map<String, Integer> aliasGroupByNormalizedName;

    public RdnsCityRules(
            Set<String> ignoredPrefixes,
            Map<String, String> fullCityTokens,
            List<ScopedShortCodeGroup> scopedShortCodeGroups,
            List<List<String>> cityAliases
    ) {
        this.ignoredPrefixes = normalizeLowerSet(ignoredPrefixes);
        this.fullCityTokens = normalizeTokenMap(fullCityTokens);
        this.scopedShortCodeGroups = scopedShortCodeGroups == null
                ? List.of()
                : Collections.unmodifiableList(new ArrayList<>(scopedShortCodeGroups));

        Map<String, Integer> aliasMap = new HashMap<>();
        if (cityAliases != null) {
            int gid = 1;
            for (List<String> group : cityAliases) {
                if (group == null || group.isEmpty()) {
                    continue;
                }
                for (String alias : group) {
                    String norm = normalizeCityName(alias);
                    if (!norm.isEmpty()) {
                        aliasMap.put(norm, gid);
                    }
                }
                gid++;
            }
        }
        this.aliasGroupByNormalizedName = Collections.unmodifiableMap(aliasMap);
    }

    public static RdnsCityRules defaultRules() {
        RdnsCityRules cached = defaultInstance;
        if (cached != null) {
            return cached;
        }
        synchronized (RdnsCityRules.class) {
            if (defaultInstance != null) {
                return defaultInstance;
            }
            try (InputStream in = RdnsCityRules.class.getResourceAsStream(BUNDLED_RESOURCE)) {
                if (in != null) {
                    defaultInstance = load(in);
                } else {
                    defaultInstance = empty();
                }
            } catch (IOException ex) {
                defaultInstance = empty();
            }
            return defaultInstance;
        }
    }

    public static RdnsCityRules empty() {
        return new RdnsCityRules(Set.of(), Map.of(), List.of(), List.of());
    }

    public static RdnsCityRules load(Path path) throws IOException {
        try (InputStream in = Files.newInputStream(path)) {
            return load(in);
        }
    }

    public static RdnsCityRules load(InputStream inputStream) {
        if (inputStream == null) {
            return defaultRules();
        }
        LoaderOptions opts = new LoaderOptions();
        opts.setAllowDuplicateKeys(false);
        Yaml yaml = new Yaml(new SafeConstructor(opts));
        Object loaded = yaml.load(inputStream);
        if (!(loaded instanceof Map<?, ?> map)) {
            return empty();
        }

        Set<String> ignored = readStringSet(map.get("ignored-prefixes"));
        Map<String, String> fullTokens = readStringMap(map.get("full-city-tokens"));
        List<ScopedShortCodeGroup> groups = readScopedGroups(map.get("scoped-short-codes"));
        List<List<String>> aliases = readAliasGroups(map.get("city-aliases"));

        return new RdnsCityRules(ignored, fullTokens, groups, aliases);
    }

    public Set<String> ignoredPrefixes() {
        return ignoredPrefixes;
    }

    public Map<String, String> fullCityTokens() {
        return fullCityTokens;
    }

    public List<ScopedShortCodeGroup> scopedShortCodeGroups() {
        return scopedShortCodeGroups;
    }

    /**
     * Infers a residential ISP branch city from a reverse-DNS hostname.
     * Always returns {@code ""} for hostnames matching hosting/VPN rules.
     */
    public String inferCity(String rdns, AsnRules asnRules) {
        if (rdns == null || rdns.isBlank()) {
            return "";
        }
        String low = rdns.trim().toLowerCase(Locale.ROOT);
        while (low.endsWith(".")) {
            low = low.substring(0, low.length() - 1);
        }
        if (low.isEmpty()) {
            return "";
        }
        // Never infer a residential city from datacenter, VPN, proxy, or Tor hostnames
        if (IpIntelClassifier.looksLikeHostingOrVpn(asnRules, "", "", low)) {
            return "";
        }

        List<ScopedShortCodeGroup> matchingGroups = new ArrayList<>();
        for (ScopedShortCodeGroup group : scopedShortCodeGroups) {
            if (group.matchesDomain(low)) {
                matchingGroups.add(group);
            }
        }

        String[] labels = low.split("\\.");
        // Inspect labels from left (most specific) to right, excluding TLD
        int maxIdx = Math.max(0, labels.length - 1);
        for (int li = 0; li < maxIdx; li++) {
            String label = labels[li];
            if (label.isEmpty() || isAllDigits(label)) {
                continue;
            }
            String direct = matchToken(label, matchingGroups);
            if (!direct.isEmpty()) {
                return direct;
            }
            String[] subs = label.split("[-_]+");
            if (subs.length > 1) {
                for (String sub : subs) {
                    String hit = matchToken(sub, matchingGroups);
                    if (!hit.isEmpty()) {
                        return hit;
                    }
                }
            }
        }
        return "";
    }

    /**
     * Loose city-name comparison handling aliases, transliterations, and suffixes
     * (e.g. "Frankfurt" vs "Frankfurt am Main", "Yekaterinburg" vs "Ekaterinburg").
     */
    public boolean sameCityLoose(String a, String b) {
        String na = normalizeCityName(a);
        String nb = normalizeCityName(b);
        if (na.isEmpty() || nb.isEmpty()) {
            return false;
        }
        if (na.equals(nb)) {
            return true;
        }
        Integer ga = aliasGroupByNormalizedName.get(na);
        Integer gb = aliasGroupByNormalizedName.get(nb);
        if (ga != null && ga.equals(gb)) {
            return true;
        }
        return (na.length() >= 4 && nb.contains(na)) || (nb.length() >= 4 && na.contains(nb));
    }

    private String matchToken(String rawToken, List<ScopedShortCodeGroup> matchingGroups) {
        if (rawToken == null || rawToken.length() < 2) {
            return "";
        }
        // Strip trailing digits such as "ekb01" -> "ekb", "fra2" -> "fra"
        int end = rawToken.length();
        while (end > 0 && Character.isDigit(rawToken.charAt(end - 1))) {
            end--;
        }
        if (end < 2) {
            return "";
        }
        String tok = rawToken.substring(0, end);
        if (ignoredPrefixes.contains(tok)) {
            return "";
        }
        String full = fullCityTokens.get(tok);
        if (full != null) {
            return full;
        }
        for (ScopedShortCodeGroup group : matchingGroups) {
            String hit = group.codes().get(tok);
            if (hit != null) {
                return hit;
            }
        }
        return "";
    }

    private static boolean isAllDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static String normalizeCityName(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        return raw.trim().toLowerCase(Locale.ROOT).replaceAll("\\s+", " ");
    }

    private static Set<String> normalizeLowerSet(Set<String> raw) {
        if (raw == null || raw.isEmpty()) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (String item : raw) {
            if (item != null && !item.isBlank()) {
                out.add(item.trim().toLowerCase(Locale.ROOT));
            }
        }
        return Collections.unmodifiableSet(out);
    }

    private static Map<String, String> normalizeTokenMap(Map<String, String> raw) {
        if (raw == null || raw.isEmpty()) {
            return Map.of();
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : raw.entrySet()) {
            if (e.getKey() == null || e.getValue() == null) {
                continue;
            }
            String k = e.getKey().trim().toLowerCase(Locale.ROOT);
            String v = e.getValue().trim();
            if (!k.isEmpty() && !v.isEmpty()) {
                out.put(k, v);
            }
        }
        return Collections.unmodifiableMap(out);
    }

    private static Set<String> readStringSet(Object value) {
        if (!(value instanceof Iterable<?> iterable)) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (Object elem : iterable) {
            if (elem != null) {
                String s = elem.toString().trim();
                if (!s.isEmpty()) {
                    out.add(s);
                }
            }
        }
        return out;
    }

    private static List<String> readLowerList(Object value) {
        if (!(value instanceof Iterable<?> iterable)) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (Object elem : iterable) {
            if (elem != null) {
                String s = elem.toString().trim().toLowerCase(Locale.ROOT);
                if (!s.isEmpty()) {
                    out.add(s);
                }
            }
        }
        return out;
    }

    private static Map<String, String> readStringMap(Object value) {
        if (!(value instanceof Map<?, ?> map)) {
            return Map.of();
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            if (e.getKey() != null && e.getValue() != null) {
                String k = e.getKey().toString().trim().toLowerCase(Locale.ROOT);
                String v = e.getValue().toString().trim();
                if (!k.isEmpty() && !v.isEmpty()) {
                    out.put(k, v);
                }
            }
        }
        return out;
    }

    private static List<ScopedShortCodeGroup> readScopedGroups(Object value) {
        if (!(value instanceof Map<?, ?> root)) {
            return List.of();
        }
        List<ScopedShortCodeGroup> out = new ArrayList<>();
        for (Map.Entry<?, ?> entry : root.entrySet()) {
            if (entry.getKey() == null || !(entry.getValue() instanceof Map<?, ?> section)) {
                continue;
            }
            String groupName = entry.getKey().toString().trim();
            List<String> markers = readLowerList(section.get("domain-markers"));
            Map<String, String> codes = readStringMap(section.get("codes"));
            if (!markers.isEmpty() && !codes.isEmpty()) {
                out.add(new ScopedShortCodeGroup(groupName, markers, codes));
            }
        }
        return out;
    }

    private static List<List<String>> readAliasGroups(Object value) {
        if (!(value instanceof Iterable<?> iterable)) {
            return List.of();
        }
        List<List<String>> out = new ArrayList<>();
        for (Object elem : iterable) {
            if (elem instanceof Iterable<?> inner) {
                List<String> group = new ArrayList<>();
                for (Object item : inner) {
                    if (item != null) {
                        String s = item.toString().trim();
                        if (!s.isEmpty()) {
                            group.add(s);
                        }
                    }
                }
                if (group.size() >= 2) {
                    out.add(group);
                }
            }
        }
        return out;
    }
}
