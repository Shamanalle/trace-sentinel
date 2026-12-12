package com.kasper.tracesentinel.common.ip;

import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Bounded sliding-window tracker detecting coordinated bursts of fresh account joins
 * originating from the same IPv4 {@code /20} subnet or Autonomous System Number (ASN).
 */
public final class NetworkSurgeTracker {

    public static final long DEFAULT_WINDOW_MS = 30L * 60_000L;
    public static final int DEFAULT_THRESHOLD = 4;
    public static final int DEFAULT_MAX_BUCKETS = 512;
    public static final int DEFAULT_MAX_ALERTED_KEYS = 256;

    public record SurgeResult(int activeCount, boolean newlyTriggered) {
        public static final SurgeResult NONE = new SurgeResult(0, false);
    }

    private final Map<String, Map<UUID, Long>> subnet20Joins = new ConcurrentHashMap<>();
    private final Map<String, Map<UUID, Long>> asnJoins = new ConcurrentHashMap<>();
    private final Map<String, Long> alertedKeys = new ConcurrentHashMap<>();

    private final int maxBuckets;
    private final int maxAlertedKeys;
    private volatile long windowMs;
    private volatile int threshold;

    public NetworkSurgeTracker() {
        this(DEFAULT_WINDOW_MS, DEFAULT_THRESHOLD, DEFAULT_MAX_BUCKETS, DEFAULT_MAX_ALERTED_KEYS);
    }

    public NetworkSurgeTracker(long windowMs, int threshold) {
        this(windowMs, threshold, DEFAULT_MAX_BUCKETS, DEFAULT_MAX_ALERTED_KEYS);
    }

    public NetworkSurgeTracker(long windowMs, int threshold, int maxBuckets, int maxAlertedKeys) {
        this.windowMs = Math.max(60_000L, windowMs);
        this.threshold = Math.max(2, threshold);
        this.maxBuckets = Math.max(16, maxBuckets);
        this.maxAlertedKeys = Math.max(16, maxAlertedKeys);
    }

    public void configure(long windowMs, int threshold) {
        this.windowMs = Math.max(60_000L, windowMs);
        this.threshold = Math.max(2, threshold);
    }

    public long getWindowMs() {
        return windowMs;
    }

    public int getThreshold() {
        return threshold;
    }

    public SurgeResult recordSubnet20Hit(String subnet20, UUID uuid, long nowMs) {
        if (subnet20 == null || subnet20.isBlank()) {
            return SurgeResult.NONE;
        }
        return recordHit(subnet20Joins, subnet20.trim(), uuid, nowMs, "SUBNET_SURGE");
    }

    public SurgeResult recordAsnHit(String asn, UUID uuid, long nowMs) {
        String norm = AsnRules.normalizeAsn(asn);
        if (norm.isEmpty()) {
            return SurgeResult.NONE;
        }
        return recordHit(asnJoins, norm, uuid, nowMs, "ASN_SURGE");
    }

    public int getSubnet20Count(String subnet20, long nowMs) {
        if (subnet20 == null || subnet20.isBlank()) {
            return 0;
        }
        return getActiveCount(subnet20Joins, subnet20.trim(), nowMs);
    }

    public int getAsnCount(String asn, long nowMs) {
        String norm = AsnRules.normalizeAsn(asn);
        if (norm.isEmpty()) {
            return 0;
        }
        return getActiveCount(asnJoins, norm, nowMs);
    }

    public void prune(long nowMs) {
        long win = this.windowMs;
        pruneMap(subnet20Joins, nowMs, win);
        pruneMap(asnJoins, nowMs, win);
        alertedKeys.entrySet().removeIf(e -> (nowMs - e.getValue()) > win);
        if (alertedKeys.size() > maxAlertedKeys) {
            alertedKeys.clear();
        }
    }

    public int trackedSubnetBuckets() {
        return subnet20Joins.size();
    }

    public int trackedAsnBuckets() {
        return asnJoins.size();
    }

    private SurgeResult recordHit(
            Map<String, Map<UUID, Long>> map,
            String key,
            UUID uuid,
            long nowMs,
            String tag
    ) {
        if (key.isEmpty() || uuid == null) {
            return SurgeResult.NONE;
        }
        long win = this.windowMs;
        if (map.size() >= maxBuckets && !map.containsKey(key)) {
            pruneMap(map, nowMs, win);
            if (map.size() >= maxBuckets) {
                Iterator<String> it = map.keySet().iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
        }
        Map<UUID, Long> bucket = map.computeIfAbsent(key, k -> new ConcurrentHashMap<>());
        bucket.put(uuid, nowMs);
        bucket.entrySet().removeIf(e -> (nowMs - e.getValue()) > win);
        int count = bucket.size();

        boolean newlyTriggered = false;
        if (count >= this.threshold) {
            String alertKey = tag + ":" + key.toUpperCase(Locale.ROOT);
            Long prevAlert = alertedKeys.get(alertKey);
            if (prevAlert == null || (nowMs - prevAlert) > win) {
                if (alertedKeys.size() >= maxAlertedKeys && !alertedKeys.containsKey(alertKey)) {
                    alertedKeys.entrySet().removeIf(e -> (nowMs - e.getValue()) > win);
                    if (alertedKeys.size() >= maxAlertedKeys) {
                        alertedKeys.clear();
                    }
                }
                alertedKeys.put(alertKey, nowMs);
                newlyTriggered = true;
            }
        }
        return new SurgeResult(count, newlyTriggered);
    }

    private int getActiveCount(Map<String, Map<UUID, Long>> map, String key, long nowMs) {
        Map<UUID, Long> bucket = map.get(key);
        if (bucket == null || bucket.isEmpty()) {
            return 0;
        }
        long win = this.windowMs;
        int active = 0;
        for (Long ts : bucket.values()) {
            if (ts != null && (nowMs - ts) <= win) {
                active++;
            }
        }
        return active;
    }

    private static void pruneMap(Map<String, Map<UUID, Long>> map, long nowMs, long windowMs) {
        if (map.isEmpty()) {
            return;
        }
        Iterator<Map.Entry<String, Map<UUID, Long>>> it = map.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Map<UUID, Long>> entry = it.next();
            Map<UUID, Long> bucket = entry.getValue();
            if (bucket == null) {
                it.remove();
                continue;
            }
            bucket.entrySet().removeIf(e -> (nowMs - e.getValue()) > windowMs);
            if (bucket.isEmpty()) {
                it.remove();
            }
        }
    }
}
