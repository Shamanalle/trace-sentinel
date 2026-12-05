package com.kasper.tracesentinel.common.antiraid;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;

/**
 * Pure-Java anti-raid primitives shared across server platforms:
 * <ul>
 *   <li>O(1) sliding-window IP pre-login flood counter ({@link IpWindowCounter});</li>
 *   <li>Color-code stripping, Cyrillic/Latin homoglyph folding, and run-length collapsing;</li>
 *   <li>Random-tail resistant prefix/full cross-account spam signature detector ({@link CrossAccountSpamDetector});</li>
 *   <li>Blocked symbol filter and chat-command message body extractor.</li>
 * </ul>
 */
public final class AntiRaidCore {

    public static final List<String> DEFAULT_BLOCKED_SYMBOLS = List.of(
            "\u5350", "\u534D", "\u0FD5", "\u0FD6", "\u0FD7", "\u0FD8"
    );

    public static final Set<String> MONITORED_CHAT_COMMANDS = Set.of(
            "anon", "do", "me",
            "tell", "msg", "w", "m", "t", "pm", "whisper",
            "r", "reply", "mail",
            "ball", "coin", "dice", "try", "helper"
    );

    public static final Set<String> PM_TARGET_COMMANDS = Set.of(
            "tell", "msg", "w", "m", "t", "pm", "whisper"
    );

    private AntiRaidCore() {
    }

    /**
     * Thread-safe O(1) fixed-window counter per IP address for pre-login flood protection.
     */
    public static final class IpWindowCounter {
        private long windowStartMs;
        private int count;

        public IpWindowCounter(long nowMs) {
            this.windowStartMs = nowMs;
            this.count = 0;
        }

        public synchronized int incrementAndGet(long nowMs, long windowMs) {
            if (nowMs - windowStartMs > windowMs) {
                windowStartMs = nowMs;
                count = 1;
            } else {
                count++;
            }
            return count;
        }

        public synchronized int getCount(long nowMs, long windowMs) {
            if (nowMs - windowStartMs > windowMs) {
                return 0;
            }
            return count;
        }

        public synchronized boolean isExpired(long nowMs, long windowMs) {
            return nowMs - windowStartMs > windowMs;
        }
    }

    public record SpamHit(UUID uuid, String name, String ip, long timestamp) {
        public SpamHit {
            name = name == null ? "" : name;
            ip = ip == null ? "" : ip;
        }
    }

    public record SpamVerdict(boolean triggered, int distinctSenders, int recentRegSenders, List<SpamHit> hits) {
        public static final SpamVerdict CLEAN = new SpamVerdict(false, 0, 0, List.of());

        public SpamVerdict {
            hits = hits == null ? List.of() : List.copyOf(hits);
        }
    }

    /**
     * Bounded, thread-safe cross-account spam detector immune to homoglyph obfuscation
     * and randomized trailing characters appended by spam bots.
     */
    public static final class CrossAccountSpamDetector {
        private final int maxKeys;
        private final Map<String, List<SpamHit>> buckets = new ConcurrentHashMap<>();

        public CrossAccountSpamDetector(int maxKeys) {
            this.maxKeys = Math.max(16, maxKeys);
        }

        public SpamVerdict inspectAndRecord(
                UUID senderUuid,
                String senderName,
                String senderIp,
                String rawText,
                long nowMs,
                long windowMs,
                int minLength,
                int distinctThreshold,
                Predicate<UUID> isRecentlyRegistered
        ) {
            if (senderUuid == null || rawText == null || rawText.isBlank()) {
                return SpamVerdict.CLEAN;
            }
            int effMinLen = Math.max(1, minLength);
            int effThreshold = Math.max(2, distinctThreshold);

            String normalized = normalizeForSpamDetection(rawText);
            if (normalized.length() < effMinLen) {
                return SpamVerdict.CLEAN;
            }
            List<String> keys = buildSpamSignatureKeys(normalized, effMinLen);
            if (keys.isEmpty()) {
                return SpamVerdict.CLEAN;
            }

            if (buckets.size() > maxKeys) {
                pruneExpired(nowMs, windowMs);
                if (buckets.size() > maxKeys) {
                    int toDrop = Math.max(1, maxKeys / 5);
                    Iterator<String> it = buckets.keySet().iterator();
                    int dropped = 0;
                    while (it.hasNext() && dropped < toDrop) {
                        it.next();
                        it.remove();
                        dropped++;
                    }
                }
            }

            String safeName = senderName != null ? senderName : "";
            String safeIp = senderIp != null ? senderIp : "";

            for (String key : keys) {
                List<SpamHit> list = buckets.computeIfAbsent(key, k -> new ArrayList<>());
                List<SpamHit> snapshot;
                int distinctSenders;
                int recentRegSenders;
                synchronized (list) {
                    list.removeIf(h -> nowMs - h.timestamp() > windowMs);
                    list.add(new SpamHit(senderUuid, safeName, safeIp, nowMs));
                    Set<UUID> uniq = new HashSet<>();
                    Set<UUID> uniqRecent = new HashSet<>();
                    for (SpamHit h : list) {
                        uniq.add(h.uuid());
                        if (isRecentlyRegistered != null && isRecentlyRegistered.test(h.uuid())) {
                            uniqRecent.add(h.uuid());
                        }
                    }
                    distinctSenders = uniq.size();
                    recentRegSenders = uniqRecent.size();
                    snapshot = List.copyOf(list);
                }
                // Anti-framing guard: requires >= distinctThreshold distinct accounts OR >= 2 fresh accounts
                if (distinctSenders >= effThreshold || recentRegSenders >= 2) {
                    return new SpamVerdict(true, distinctSenders, recentRegSenders, snapshot);
                }
            }
            return SpamVerdict.CLEAN;
        }

        public void pruneExpired(long nowMs, long windowMs) {
            buckets.entrySet().removeIf(entry -> {
                List<SpamHit> list = entry.getValue();
                if (list == null) {
                    return true;
                }
                synchronized (list) {
                    list.removeIf(h -> nowMs - h.timestamp() > windowMs);
                    return list.isEmpty();
                }
            });
        }

        public void clear() {
            buckets.clear();
        }

        public int trackedKeyCount() {
            return buckets.size();
        }
    }

    /**
     * Normalizes text for cross-account spam matching: strips legacy/hex color codes,
     * folds Cyrillic/Latin visual homoglyphs, retains alphanumeric characters (preserving IP ads),
     * and collapses character repetitions beyond length 2.
     */
    public static String normalizeForSpamDetection(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(text.length());
        char prev = 0;
        int run = 0;
        for (int i = 0; i < text.length(); i++) {
            char raw = text.charAt(i);
            if ((raw == '§' || raw == '&') && i + 1 < text.length()) {
                char next = text.charAt(i + 1);
                if (next == '#' && i + 7 < text.length()) {
                    i += 7;
                    continue;
                }
                if ("0123456789abcdefklmnorxABCDEFKLMNORX".indexOf(next) >= 0) {
                    i++;
                    continue;
                }
            }
            char c = foldHomoglyph(Character.toLowerCase(raw));
            if (Character.isLetterOrDigit(c)) {
                if (c == prev) {
                    run++;
                    if (run > 2) {
                        continue;
                    }
                } else {
                    prev = c;
                    run = 1;
                }
                sb.append(c);
            }
        }
        return sb.toString();
    }

    public static char foldHomoglyph(char c) {
        return switch (Character.toLowerCase(c)) {
            case 'а' -> 'a';
            case 'в' -> 'b';
            case 'с' -> 'c';
            case 'е', 'ё' -> 'e';
            case 'н' -> 'h';
            case 'к' -> 'k';
            case 'м' -> 'm';
            case 'о' -> 'o';
            case 'р' -> 'p';
            case 'т' -> 't';
            case 'у' -> 'y';
            case 'х' -> 'x';
            default -> c;
        };
    }

    /**
     * Builds full-message and prefix signature keys so randomized bot tails (e.g. {@code "... #4821"})
     * still collide into the same signature bucket.
     */
    public static List<String> buildSpamSignatureKeys(String normalized, int minLength) {
        if (normalized == null || normalized.isEmpty()) {
            return List.of();
        }
        List<String> keys = new ArrayList<>(2);
        keys.add("f:" + normalized);
        if (normalized.length() >= Math.max(minLength + 4, 24)) {
            int pfxLen = Math.min(28, Math.max(20, normalized.length() - 4));
            keys.add("p:" + normalized.substring(0, pfxLen));
        }
        return Collections.unmodifiableList(keys);
    }

    public static boolean containsBlockedSymbol(String text, Collection<String> blockedSymbols) {
        if (text == null || text.isEmpty() || blockedSymbols == null || blockedSymbols.isEmpty()) {
            return false;
        }
        for (String sym : blockedSymbols) {
            if (sym != null && !sym.isEmpty() && text.contains(sym)) {
                return true;
            }
        }
        return false;
    }

    public static String extractCommandMessageBody(String cmd, String argsPart) {
        if (argsPart == null || argsPart.isBlank()) {
            return "";
        }
        if ("mail".equals(cmd)) {
            String[] parts = argsPart.split("\\s+", 3);
            if (parts.length >= 3 && "send".equalsIgnoreCase(parts[0])) {
                return parts[2];
            }
            if (parts.length >= 2) {
                int sp = argsPart.indexOf(' ');
                return sp >= 0 ? argsPart.substring(sp + 1).trim() : "";
            }
            return "";
        }
        if (PM_TARGET_COMMANDS.contains(cmd)) {
            int sp = argsPart.indexOf(' ');
            return sp >= 0 ? argsPart.substring(sp + 1).trim() : "";
        }
        return argsPart;
    }
}
