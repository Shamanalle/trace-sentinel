package com.kasper.tracesentinel.api;

import com.kasper.tracesentinel.common.correlation.AltCorrelationEngine;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import com.kasper.tracesentinel.common.report.DossierExporter;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * Public read-only forensics and anti-raid API for third-party plugins.
 *
 * <p>Retrieve via {@code Bukkit.getServicesManager().load(TraceSentinelAPI.class)} or {@link #get()}.
 */
public interface TraceSentinelAPI {

    /**
     * Returns the currently registered TraceSentinel API instance, or {@code null} if the plugin is disabled.
     */
    static TraceSentinelAPI get() {
        return TraceSentinelApiHolder.get();
    }

    /**
     * Registers or clears the active API singleton (called internally by {@code TraceSentinelPlugin}).
     */
    static void setInstance(TraceSentinelAPI instance) {
        TraceSentinelApiHolder.set(instance);
    }

    /**
     * Returns an immutable forensic profile snapshot by player UUID, if recorded.
     */
    Optional<AltCorrelationEngine.ProfileView> getProfile(UUID uuid);

    /**
     * Returns an immutable forensic profile snapshot by current or historical username, if recorded.
     */
    Optional<AltCorrelationEngine.ProfileView> getProfile(String name);

    /**
     * Computes ranked alt correlation matches for the target player.
     *
     * @param uuid  target player UUID
     * @param limit maximum number of matches to return (clamped to {@code 1..50})
     */
    List<AltCorrelationEngine.CorrelationResult> getAltMatches(UUID uuid, int limit);

    /**
     * Computes the connected-component alt cluster for the target player.
     */
    AltCorrelationEngine.ClusterInfo getCluster(UUID uuid);

    /**
     * Convenience helper returning the UUID members of the player's connected-component alt cluster.
     */
    default Set<UUID> getAltCluster(UUID uuid) {
        AltCorrelationEngine.ClusterInfo info = getCluster(uuid);
        return info != null ? info.members() : Set.of();
    }

    /**
     * Compares two profiles and returns the full correlation breakdown (supporting &amp; counter signals).
     */
    Optional<AltCorrelationEngine.CorrelationResult> compare(UUID first, UUID second);

    /**
     * Returns cached IP intelligence metadata for the given IP address, if available.
     */
    Optional<IpIntelClassifier.IpIntelRecord> getIpIntel(String ip);

    /**
     * Returns {@code true} while the fail-closed Anti-Raid shield is active.
     */
    boolean isRaidActive();

    /**
     * Returns remaining seconds for the active Anti-Raid shield, or {@code 0} when in standby.
     */
    long getRaidRemainingSeconds();

    /**
     * Returns {@code true} if the player is currently flagged as a raid bot.
     */
    boolean isFlaggedBot(UUID uuid);

    /**
     * Returns {@code true} if the player is currently shadow-muted by a forensic watchlist rule.
     */
    boolean isShadowMuted(UUID uuid);

    /**
     * Returns the player's stabilized biometric mouse sensitivity percentage ({@code 0..200}), if available.
     */
    Optional<Integer> getMouseSensitivity(UUID uuid);

    /**
     * Asynchronously exports a player's forensic dossier to disk in JSON or Markdown format.
     */
    CompletableFuture<Path> exportDossier(UUID uuid, DossierExporter.Format format);

    /**
     * Returns the total number of forensic profiles currently loaded.
     */
    int getProfileCount();

    /**
     * Evaluates the physical GeoIP-vs-RTT consistency verdict for the player's latest IP,
     * or {@link IpIntelClassifier.GeoRttVerdict#UNKNOWN} if insufficient RTT or coordinate data exists.
     *
     * @since 1.1.0
     */
    default IpIntelClassifier.GeoRttVerdict getGeoRttVerdict(UUID uuid) {
        return IpIntelClassifier.GeoRttVerdict.UNKNOWN;
    }

    /**
     * Estimates the player's probable UTC timezone offset from their 24-hour active-play histogram,
     * or {@link AltCorrelationEngine.TimezoneEstimate#UNKNOWN} if insufficient activity is recorded.
     *
     * @since 1.1.0
     */
    default AltCorrelationEngine.TimezoneEstimate getEstimatedTimezone(UUID uuid) {
        return AltCorrelationEngine.TimezoneEstimate.UNKNOWN;
    }

    /**
     * Returns the short SHA-256 hash of the player's {@code CONFIGURATION}-phase login packet sequence.
     *
     * @since 1.1.0
     */
    default Optional<String> getHandshakeHash(UUID uuid) {
        return Optional.empty();
    }

    /**
     * Returns protocol/resource-pack anomaly flags observed for the player
     * (e.g. {@code NO_BRAND}, {@code NO_KNOWN_PACKS}, {@code BRAND_SPOOF}, {@code PACK_FAKE_APPLY}, {@code PACK_FAST_APPLY}).
     *
     * @since 1.1.0
     */
    default Set<String> getLoginAnomalyFlags(UUID uuid) {
        return Set.of();
    }

    /**
     * Returns the number of unique fresh accounts seen from the given IP's {@code /20} subnet
     * inside the active surge window.
     *
     * @since 1.1.0
     */
    default int getSubnet20SurgeCount(String ip) {
        return 0;
    }

    /**
     * Returns the number of unique fresh accounts seen from the given ASN inside the active surge window.
     *
     * @since 1.1.0
     */
    default int getAsnSurgeCount(String asn) {
        return 0;
    }
}
