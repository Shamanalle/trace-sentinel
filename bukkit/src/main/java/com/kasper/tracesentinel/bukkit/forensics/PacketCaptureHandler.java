package com.kasper.tracesentinel.bukkit.forensics;

import java.util.UUID;

/**
 * Pure Java / Bukkit packet telemetry callback sink decoupled from PacketEvents classes.
 * All methods may be invoked on Netty I/O threads and MUST be non-blocking.
 */
public interface PacketCaptureHandler {

    void onHandshake(Object channel, String ip, String rawAddress, int serverPort, int protocolVersion);

    void onLoginStart(Object channel, String username, UUID clientUuid);

    /**
     * Records a client packet step observed during the {@code CONFIGURATION} phase
     * ({@code CI}, {@code BR}, {@code RG}, {@code PL}, {@code KP}, {@code CE}).
     */
    default void onConfigurationStep(Object channel, UUID userUuid, String stepCode) {
    }

    void onClientPluginMessage(Object channel, UUID userUuid, String pluginChannel, byte[] data);

    void onPlayerRotation(UUID userUuid, float pitch);

    void onServerTeleport(UUID userUuid);
}
