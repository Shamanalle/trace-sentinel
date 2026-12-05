package com.kasper.tracesentinel.common.ip;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Immutable ASN, keyword, and rDNS classification ruleset loaded from {@code asn-rules.yml}.
 */
public final class AsnRules {

    private static final String BUNDLED_RESOURCE = "/asn-rules.yml";

    private static final Pattern FALLBACK_RDNS_MOBILE = Pattern.compile(
            "(?i)(^|[.\\-_])(mobile|mob|gprs|lte|3g|4g|5g|umts|wap|cellular|cgnat|nat-pool|carrier|vf-ua|tmobile|t-mobile|vzw|wireless|docomo|jio|airtel|tele2|yota|megafon|kcell|kyivstar|lifecell)([.\\-_]|$)"
    );
    private static final Pattern FALLBACK_RDNS_BROADBAND = Pattern.compile(
            "(?i)(^|[.\\-_])(broadband|corbina|ftth|fios|fiber|fibre|gpon|dsl|adsl|vdsl|home|cable|dynamic|dyn|dhcp|ppp|pppoe|static|client|res|residential|comcast|hsd1|spectrum|xfinity)([.\\-_]|$)"
    );
    private static final Pattern FALLBACK_ORG_MOBILE = Pattern.compile(
            "(?i)(mobile|cellular|wireless|t-mobile|verizon wireless|at&t mobility|vodafone|vf ukraine|reliance jio|bharti airtel|ntt docomo|softbank|kddi|sk telecom|kcell|kyivstar|lifecell|tele2|t2 mobile|yota|megafon|bouygues|sfr)"
    );

    private static volatile AsnRules defaultInstance;

    private final Set<String> hostingVpnAsns;
    private final Set<String> mobileCgnatAsns;
    private final Set<String> dynamicResidentialAsns;
    private final List<String> hostingKeywords;
    private final Pattern rdnsMobilePattern;
    private final Pattern rdnsBroadbandPattern;
    private final Pattern orgMobilePattern;

    public AsnRules(
            Set<String> hostingVpnAsns,
            Set<String> mobileCgnatAsns,
            Set<String> dynamicResidentialAsns,
            List<String> hostingKeywords,
            Pattern rdnsMobilePattern,
            Pattern rdnsBroadbandPattern,
            Pattern orgMobilePattern
    ) {
        this.hostingVpnAsns = normalizeAsnSet(hostingVpnAsns);
        this.mobileCgnatAsns = normalizeAsnSet(mobileCgnatAsns);
        this.dynamicResidentialAsns = normalizeAsnSet(dynamicResidentialAsns);
        this.hostingKeywords = normalizeKeywords(hostingKeywords);
        this.rdnsMobilePattern = rdnsMobilePattern != null ? rdnsMobilePattern : FALLBACK_RDNS_MOBILE;
        this.rdnsBroadbandPattern = rdnsBroadbandPattern != null ? rdnsBroadbandPattern : FALLBACK_RDNS_BROADBAND;
        this.orgMobilePattern = orgMobilePattern != null ? orgMobilePattern : FALLBACK_ORG_MOBILE;
    }

    /**
     * Returns the cached bundled default ruleset from {@code /asn-rules.yml}.
     */
    public static AsnRules defaultRules() {
        AsnRules cached = defaultInstance;
        if (cached != null) {
            return cached;
        }
        synchronized (AsnRules.class) {
            if (defaultInstance != null) {
                return defaultInstance;
            }
            try (InputStream in = AsnRules.class.getResourceAsStream(BUNDLED_RESOURCE)) {
                if (in != null) {
                    defaultInstance = load(in);
                } else {
                    defaultInstance = new AsnRules(
                            Set.of(), Set.of(), Set.of(), List.of(),
                            FALLBACK_RDNS_MOBILE, FALLBACK_RDNS_BROADBAND, FALLBACK_ORG_MOBILE
                    );
                }
            } catch (IOException ex) {
                defaultInstance = new AsnRules(
                        Set.of(), Set.of(), Set.of(), List.of(),
                        FALLBACK_RDNS_MOBILE, FALLBACK_RDNS_BROADBAND, FALLBACK_ORG_MOBILE
                );
            }
            return defaultInstance;
        }
    }

    /**
     * Loads ASN classification rules from a YAML file on disk.
     */
    public static AsnRules load(Path path) throws IOException {
        try (InputStream in = Files.newInputStream(path)) {
            return load(in);
        }
    }

    /**
     * Loads ASN classification rules from a YAML input stream.
     */
    public static AsnRules load(InputStream inputStream) {
        if (inputStream == null) {
            return defaultRules();
        }
        LoaderOptions opts = new LoaderOptions();
        opts.setAllowDuplicateKeys(false);
        Yaml yaml = new Yaml(new SafeConstructor(opts));
        Object loaded = yaml.load(inputStream);
        if (!(loaded instanceof Map<?, ?> map)) {
            return new AsnRules(
                    Set.of(), Set.of(), Set.of(), List.of(),
                    FALLBACK_RDNS_MOBILE, FALLBACK_RDNS_BROADBAND, FALLBACK_ORG_MOBILE
            );
        }

        Set<String> hostingAsns = readStringSet(map.get("hosting-vpn-asns"));
        Set<String> mobileAsns = readStringSet(map.get("mobile-cgnat-asns"));
        Set<String> dynamicAsns = readStringSet(map.get("dynamic-residential-asns"));
        List<String> keywords = readStringList(map.get("hosting-keywords"));
        Pattern rdnsMobile = compileOrDefault(map.get("rdns-mobile-pattern"), FALLBACK_RDNS_MOBILE);
        Pattern rdnsBroadband = compileOrDefault(map.get("rdns-broadband-pattern"), FALLBACK_RDNS_BROADBAND);
        Pattern orgMobile = compileOrDefault(map.get("org-mobile-pattern"), FALLBACK_ORG_MOBILE);

        return new AsnRules(hostingAsns, mobileAsns, dynamicAsns, keywords, rdnsMobile, rdnsBroadband, orgMobile);
    }

    public Set<String> hostingVpnAsns() {
        return hostingVpnAsns;
    }

    public Set<String> mobileCgnatAsns() {
        return mobileCgnatAsns;
    }

    public Set<String> dynamicResidentialAsns() {
        return dynamicResidentialAsns;
    }

    public List<String> hostingKeywords() {
        return hostingKeywords;
    }

    public Pattern rdnsMobilePattern() {
        return rdnsMobilePattern;
    }

    public Pattern rdnsBroadbandPattern() {
        return rdnsBroadbandPattern;
    }

    public Pattern orgMobilePattern() {
        return orgMobilePattern;
    }

    public static String normalizeAsn(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String up = raw.trim().toUpperCase(Locale.ROOT);
        int sp = up.indexOf(' ');
        if (sp > 0) {
            up = up.substring(0, sp);
        }
        if (!up.startsWith("AS") && up.matches("^\\d+$")) {
            up = "AS" + up;
        }
        return up;
    }

    private static Set<String> normalizeAsnSet(Set<String> raw) {
        if (raw == null || raw.isEmpty()) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (String item : raw) {
            String norm = normalizeAsn(item);
            if (!norm.isEmpty()) {
                out.add(norm);
            }
        }
        return Collections.unmodifiableSet(out);
    }

    private static List<String> normalizeKeywords(List<String> raw) {
        if (raw == null || raw.isEmpty()) {
            return List.of();
        }
        List<String> out = new ArrayList<>(raw.size());
        for (String item : raw) {
            if (item != null && !item.isBlank()) {
                out.add(item.trim().toLowerCase(Locale.ROOT));
            }
        }
        return Collections.unmodifiableList(out);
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

    private static List<String> readStringList(Object value) {
        if (!(value instanceof Iterable<?> iterable)) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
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

    private static Pattern compileOrDefault(Object raw, Pattern fallback) {
        if (raw == null) {
            return fallback;
        }
        String expr = raw.toString().trim();
        if (expr.isEmpty()) {
            return fallback;
        }
        try {
            return Pattern.compile(expr);
        } catch (PatternSyntaxException ex) {
            return fallback;
        }
    }
}
