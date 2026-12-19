package com.kasper.tracesentinel.common.webhook;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * Bounded asynchronous Discord webhook alert dispatcher with HTTP 429 {@code Retry-After} handling.
 *
 * <p>Uses a single daemon thread backed by an {@link ArrayBlockingQueue} of capacity 64 so webhook
 * delivery never blocks server tick threads or grows memory unboundedly during raids.
 */
public final class DiscordWebhookNotifier {

    public static final String USER_AGENT = "TraceSentinel/1.1.1";
    private static final int MAX_QUEUE_CAPACITY = 64;
    private static final long MIN_RETRY_DELAY_MS = 250L;
    private static final long MAX_RETRY_DELAY_MS = 15_000L;

    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    public enum AlertType {
        ALT_MATCH,
        BAN_EVASION,
        VPN_JOIN,
        BRAND_SPOOF,
        WATCHLIST_TRIGGER,
        RAID_ACTIVATED,
        GEO_RTT_MISMATCH,
        NETWORK_SURGE,
        BOT_HANDSHAKE
    }

    public record AlertPayload(
            AlertType type,
            String title,
            String description,
            Map<String, String> fields,
            int colorRgb,
            long timestampMs
    ) {
        public AlertPayload {
            Objects.requireNonNull(type, "type");
            title = title == null ? "" : title;
            description = description == null ? "" : description;
            if (fields == null || fields.isEmpty()) {
                fields = Map.of();
            } else {
                fields = Collections.unmodifiableMap(new LinkedHashMap<>(fields));
            }
            colorRgb = colorRgb & 0xFFFFFF;
            timestampMs = timestampMs > 0L ? timestampMs : System.currentTimeMillis();
        }
    }

    private final HttpClient httpClient;
    private final Logger logger;
    private final ExecutorService executor = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(MAX_QUEUE_CAPACITY),
            r -> {
                Thread th = new Thread(r, "TraceSentinel-Webhook");
                th.setDaemon(true);
                return th;
            },
            new ThreadPoolExecutor.DiscardPolicy()
    );

    private volatile String webhookUrl;
    private volatile boolean enabled;
    private volatile Set<AlertType> enabledTypes;
    private volatile boolean shuttingDown = false;

    public DiscordWebhookNotifier(String webhookUrl, Set<AlertType> enabledTypes, Logger logger) {
        this(
                webhookUrl,
                enabledTypes,
                logger,
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(4)).build()
        );
    }

    public DiscordWebhookNotifier(
            String webhookUrl,
            Set<AlertType> enabledTypes,
            Logger logger,
            HttpClient httpClient
    ) {
        this.logger = logger != null ? logger : Logger.getLogger("TraceSentinel");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        reconfigure(webhookUrl, isValidUrl(webhookUrl), enabledTypes);
    }

    public void reconfigure(String webhookUrl, boolean enabled, Set<AlertType> enabledTypes) {
        String cleanUrl = webhookUrl == null ? "" : webhookUrl.trim();
        this.webhookUrl = cleanUrl;
        this.enabled = enabled && isValidUrl(cleanUrl);
        if (enabledTypes == null || enabledTypes.isEmpty()) {
            this.enabledTypes = EnumSet.allOf(AlertType.class);
        } else {
            this.enabledTypes = Collections.unmodifiableSet(EnumSet.copyOf(enabledTypes));
        }
    }

    public boolean isEnabled() {
        return enabled && !shuttingDown && isValidUrl(webhookUrl);
    }

    /**
     * Builds a Discord-compatible JSON webhook embed body respecting Discord field length limits.
     */
    public static String buildEmbedJson(AlertPayload payload) {
        Objects.requireNonNull(payload, "payload");

        JsonObject embed = new JsonObject();
        embed.addProperty("title", clamp(payload.title(), 256));
        if (!payload.description().isEmpty()) {
            embed.addProperty("description", clamp(payload.description(), 4096));
        }
        embed.addProperty("color", payload.colorRgb() & 0xFFFFFF);
        embed.addProperty("timestamp", Instant.ofEpochMilli(payload.timestampMs()).toString());

        if (!payload.fields().isEmpty()) {
            JsonArray fieldsArr = new JsonArray();
            int count = 0;
            for (Map.Entry<String, String> entry : payload.fields().entrySet()) {
                if (count >= 25) {
                    break;
                }
                String name = entry.getKey() == null || entry.getKey().isBlank() ? "Detail" : entry.getKey().trim();
                String val = entry.getValue() == null || entry.getValue().isBlank() ? "—" : entry.getValue().trim();
                JsonObject f = new JsonObject();
                f.addProperty("name", clamp(name, 256));
                f.addProperty("value", clamp(val, 1024));
                f.addProperty("inline", true);
                fieldsArr.add(f);
                count++;
            }
            embed.add("fields", fieldsArr);
        }

        JsonObject footer = new JsonObject();
        footer.addProperty("text", "TraceSentinel · " + payload.type().name());
        embed.add("footer", footer);

        JsonArray embeds = new JsonArray();
        embeds.add(embed);

        JsonObject root = new JsonObject();
        root.addProperty("username", "TraceSentinel");
        root.add("embeds", embeds);

        return GSON.toJson(root);
    }

    public void sendAlertAsync(AlertPayload payload) {
        if (!isEnabled() || payload == null) {
            return;
        }
        if (!enabledTypes.contains(payload.type())) {
            return;
        }
        String targetUrl = this.webhookUrl;
        if (!isValidUrl(targetUrl)) {
            return;
        }
        String jsonBody = buildEmbedJson(payload);
        executor.execute(() -> deliverWithRetry(targetUrl, jsonBody));
    }

    private void deliverWithRetry(String url, String jsonBody) {
        if (shuttingDown) {
            return;
        }
        try {
            HttpResponse<String> resp = sendOnce(url, jsonBody);
            int code = resp.statusCode();
            if (code >= 200 && code < 300) {
                return;
            }
            if (code == 429 && !shuttingDown) {
                long delayMs = parseRetryAfterMs(resp);
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    return;
                }
                if (shuttingDown) {
                    return;
                }
                HttpResponse<String> retryResp = sendOnce(url, jsonBody);
                if (retryResp.statusCode() < 200 || retryResp.statusCode() >= 300) {
                    logger.warning("[TraceSentinel] Discord webhook retry failed with HTTP " + retryResp.statusCode());
                }
                return;
            }
            logger.warning("[TraceSentinel] Discord webhook delivery failed with HTTP " + code);
        } catch (Throwable ex) {
            logger.warning("[TraceSentinel] Discord webhook error: " + ex.getMessage());
        }
    }

    private HttpResponse<String> sendOnce(String url, String jsonBody) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(5))
                .header("Content-Type", "application/json; charset=UTF-8")
                .header("User-Agent", USER_AGENT)
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
                .build();
        return httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    static long parseRetryAfterMs(HttpResponse<String> resp) {
        long parsedMs = -1L;
        if (resp != null) {
            var header = resp.headers().firstValue("Retry-After");
            if (header.isPresent()) {
                try {
                    double sec = Double.parseDouble(header.get().trim());
                    // Discord's Retry-After is in seconds (float or int)
                    parsedMs = (long) Math.ceil(sec * 1000.0);
                } catch (NumberFormatException ignored) {
                }
            }
            if (parsedMs <= 0L && resp.body() != null && !resp.body().isBlank()) {
                try {
                    JsonElement el = JsonParser.parseString(resp.body());
                    if (el.isJsonObject()) {
                        JsonObject obj = el.getAsJsonObject();
                        if (obj.has("retry_after") && obj.get("retry_after").isJsonPrimitive()) {
                            double sec = obj.get("retry_after").getAsDouble();
                            parsedMs = (long) Math.ceil(sec * 1000.0);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        if (parsedMs <= 0L) {
            return 1_000L;
        }
        return Math.max(MIN_RETRY_DELAY_MS, Math.min(MAX_RETRY_DELAY_MS, parsedMs));
    }

    public void shutdown() {
        shuttingDown = true;
        executor.shutdown();
        try {
            executor.awaitTermination(3, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    private static boolean isValidUrl(String url) {
        if (url == null || url.isBlank()) {
            return false;
        }
        String u = url.trim();
        return u.startsWith("https://") || u.startsWith("http://");
    }

    private static String clamp(String text, int maxLen) {
        if (text == null) {
            return "";
        }
        return text.length() <= maxLen ? text : text.substring(0, maxLen - 3) + "...";
    }
}
