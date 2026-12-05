package com.kasper.tracesentinel.bukkit.i18n;

import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.TextColor;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.plugin.Plugin;

/**
 * Bilingual localization loader with bundled YAML extraction and automatic en_US fallback.
 */
public final class LangManager {

    public static final String DEFAULT_LOCALE = "en_US";
    private static final List<String> BUNDLED_LOCALES = List.of("en_US", "ru_RU");
    private static final Pattern SAFE_LOCALE = Pattern.compile("^[A-Za-z0-9_-]{2,32}$");

    private final Plugin plugin;
    private volatile String activeLocale = DEFAULT_LOCALE;
    private volatile Map<String, String> messages = Map.of();
    private volatile Map<String, String> fallbackMessages = Map.of();

    public LangManager(Plugin plugin) {
        this(plugin, plugin.getConfig().getString("language", DEFAULT_LOCALE));
    }

    public LangManager(Plugin plugin, String initialLocale) {
        this.plugin = plugin;
        ensureBundledFiles();
        reload(initialLocale);
    }

    private void ensureBundledFiles() {
        File langDir = new File(plugin.getDataFolder(), "lang");
        if (!langDir.exists() && !langDir.mkdirs()) {
            plugin.getLogger().warning("[Lang] Could not create lang directory: " + langDir.getAbsolutePath());
        }
        for (String loc : BUNDLED_LOCALES) {
            String resourcePath = "lang/" + loc + ".yml";
            File target = new File(plugin.getDataFolder(), resourcePath);
            if (!target.exists()) {
                try (InputStream probe = plugin.getResource(resourcePath)) {
                    if (probe != null) {
                        plugin.saveResource(resourcePath, false);
                    }
                } catch (Throwable ex) {
                    plugin.getLogger().warning("[Lang] Could not extract " + resourcePath + ": " + ex.getMessage());
                }
            }
        }
    }

    public synchronized void reload(String locale) {
        ensureBundledFiles();

        Map<String, String> bundledEn = loadFromResource("lang/" + DEFAULT_LOCALE + ".yml");
        this.fallbackMessages = Map.copyOf(bundledEn);

        String requested = sanitizeLocale(locale);
        Map<String, String> merged = new LinkedHashMap<>();

        // Start from bundled translation for the requested locale (if bundled)
        Map<String, String> bundledLoc = loadFromResource("lang/" + requested + ".yml");
        merged.putAll(bundledLoc);

        // Overlay user-edited file on disk (if present)
        File diskFile = new File(plugin.getDataFolder(), "lang/" + requested + ".yml");
        boolean foundDisk = diskFile.isFile();
        if (foundDisk) {
            merged.putAll(loadFromFile(diskFile));
        }

        if (merged.isEmpty() && !DEFAULT_LOCALE.equals(requested)) {
            plugin.getLogger().warning("[Lang] Locale '" + requested + "' not found; falling back to " + DEFAULT_LOCALE + ".");
            requested = DEFAULT_LOCALE;
            merged.putAll(bundledEn);
            File enDisk = new File(plugin.getDataFolder(), "lang/" + DEFAULT_LOCALE + ".yml");
            if (enDisk.isFile()) {
                merged.putAll(loadFromFile(enDisk));
            }
        }

        this.activeLocale = requested;
        this.messages = Map.copyOf(merged);
    }

    public String getLocale() {
        return activeLocale;
    }

    public boolean hasKey(String key) {
        if (key == null || key.isEmpty()) {
            return false;
        }
        return messages.containsKey(key) || fallbackMessages.containsKey(key);
    }

    public String raw(String key) {
        if (key == null || key.isEmpty()) {
            return "";
        }
        String value = messages.get(key);
        if (value != null) {
            return value;
        }
        String fallback = fallbackMessages.get(key);
        return fallback != null ? fallback : key;
    }

    public String format(String key, Object... kvPairs) {
        String template = raw(key);
        if (kvPairs == null || kvPairs.length < 2) {
            return template;
        }
        String out = template;
        for (int i = 0; i + 1 < kvPairs.length; i += 2) {
            if (kvPairs[i] == null) {
                continue;
            }
            String placeholder = "{" + kvPairs[i] + "}";
            String replacement = kvPairs[i + 1] != null ? String.valueOf(kvPairs[i + 1]) : "";
            out = out.replace(placeholder, replacement);
        }
        return out;
    }

    public Component text(String key, TextColor color, Object... kvPairs) {
        String formatted = format(key, kvPairs);
        return color != null ? Component.text(formatted, color) : Component.text(formatted);
    }

    private Map<String, String> loadFromResource(String resourcePath) {
        try (InputStream in = plugin.getResource(resourcePath)) {
            if (in == null) {
                return Map.of();
            }
            YamlConfiguration yaml = YamlConfiguration.loadConfiguration(
                    new InputStreamReader(in, StandardCharsets.UTF_8)
            );
            return flatten(yaml);
        } catch (Throwable ex) {
            plugin.getLogger().warning("[Lang] Failed reading bundled " + resourcePath + ": " + ex.getMessage());
            return Map.of();
        }
    }

    private Map<String, String> loadFromFile(File file) {
        try {
            YamlConfiguration yaml = YamlConfiguration.loadConfiguration(file);
            return flatten(yaml);
        } catch (Throwable ex) {
            plugin.getLogger().warning("[Lang] Failed reading " + file.getName() + ": " + ex.getMessage());
            return Map.of();
        }
    }

    private static Map<String, String> flatten(YamlConfiguration yaml) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String key : yaml.getKeys(true)) {
            if (yaml.isConfigurationSection(key)) {
                continue;
            }
            Object val = yaml.get(key);
            if (val != null) {
                out.put(key, String.valueOf(val));
            }
        }
        return out;
    }

    private static String sanitizeLocale(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_LOCALE;
        }
        String trimmed = raw.trim();
        return SAFE_LOCALE.matcher(trimmed).matches() ? trimmed : DEFAULT_LOCALE;
    }
}
