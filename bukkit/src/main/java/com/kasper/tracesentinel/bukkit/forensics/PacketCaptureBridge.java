package com.kasper.tracesentinel.bukkit.forensics;

import org.bukkit.entity.Player;

/**
 * Isolated packet capture bridge abstraction so {@link FingerprintCollector} never directly references
 * PacketEvents bytecode when PacketEvents is absent.
 */
public interface PacketCaptureBridge {

    boolean register();

    void unregister();

    int getClientProtocolVersion(Player player);

    boolean isActive();
}
