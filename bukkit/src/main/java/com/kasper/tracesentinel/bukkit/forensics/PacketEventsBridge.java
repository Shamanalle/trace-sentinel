package com.kasper.tracesentinel.bukkit.forensics;

import com.github.retrooper.packetevents.PacketEvents;
import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerCommon;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.event.PacketSendEvent;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.protocol.player.ClientVersion;
import com.github.retrooper.packetevents.protocol.player.User;
import com.github.retrooper.packetevents.wrapper.configuration.client.WrapperConfigClientPluginMessage;
import com.github.retrooper.packetevents.wrapper.handshaking.client.WrapperHandshakingClientHandshake;
import com.github.retrooper.packetevents.wrapper.login.client.WrapperLoginClientLoginStart;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientPlayerPositionAndRotation;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientPlayerRotation;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientPluginMessage;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.net.InetSocketAddress;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

/**
 * Classload-isolated PacketEvents capture bridge.
 *
 * <p>Loaded ONLY by {@link PacketCaptureBridgeFactory} when {@code packetevents} is enabled.
 * Captures pre-join {@code HANDSHAKE} (LOGIN/TRANSFER only — ignores STATUS pings),
 * {@code LOGIN_START} client UUID, true C2S {@code minecraft:brand} &amp; {@code minecraft:register}
 * channels in both Configuration and Play phases, zero-allocation rotation pitch samples,
 * and server teleport markers ({@code PLAYER_POSITION_AND_LOOK}).
 */
public final class PacketEventsBridge implements PacketCaptureBridge {

    private final Plugin plugin;
    private final PacketCaptureHandler handler;
    private final BooleanSupplier enabledSupplier;
    private volatile PacketListenerCommon registeredListener;

    public PacketEventsBridge(Plugin plugin, PacketCaptureHandler handler, BooleanSupplier enabledSupplier) {
        this.plugin = Objects.requireNonNull(plugin, "plugin");
        this.handler = Objects.requireNonNull(handler, "handler");
        this.enabledSupplier = Objects.requireNonNull(enabledSupplier, "enabledSupplier");
    }

    @Override
    public boolean register() {
        unregister();
        try {
            var api = PacketEvents.getAPI();
            if (api == null) {
                return false;
            }
            PacketListenerAbstract listener = new PacketListenerAbstract(PacketListenerPriority.MONITOR) {
                @Override
                public void onPacketReceive(PacketReceiveEvent event) {
                    if (!enabledSupplier.getAsBoolean()) {
                        return;
                    }
                    try {
                        handleIncomingPacket(event);
                    } catch (Throwable ignored) {
                    }
                }

                @Override
                public void onPacketSend(PacketSendEvent event) {
                    if (!enabledSupplier.getAsBoolean()) {
                        return;
                    }
                    try {
                        if (event.getPacketType() == PacketType.Play.Server.PLAYER_POSITION_AND_LOOK) {
                            User user = event.getUser();
                            if (user != null && user.getUUID() != null) {
                                handler.onServerTeleport(user.getUUID());
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            };
            this.registeredListener = api.getEventManager().registerListener(listener);
            plugin.getLogger().info("[Forensics] PacketEvents capture active (handshake, login, C2S brand/register, mouse biometrics).");
            return true;
        } catch (Throwable ex) {
            plugin.getLogger().warning("[Forensics] Failed to hook PacketEvents: " + ex.getMessage());
            this.registeredListener = null;
            return false;
        }
    }

    @Override
    public void unregister() {
        PacketListenerCommon listener = this.registeredListener;
        this.registeredListener = null;
        if (listener != null) {
            try {
                var api = PacketEvents.getAPI();
                if (api != null) {
                    api.getEventManager().unregisterListener(listener);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    public int getClientProtocolVersion(Player player) {
        if (player == null) {
            return -1;
        }
        try {
            var api = PacketEvents.getAPI();
            if (api == null) {
                return -1;
            }
            ClientVersion ver = api.getPlayerManager().getClientVersion(player);
            if (ver != null && ver != ClientVersion.UNKNOWN) {
                return ver.getProtocolVersion();
            }
        } catch (Throwable ignored) {
        }
        return -1;
    }

    @Override
    public boolean isActive() {
        return registeredListener != null;
    }

    private void handleIncomingPacket(PacketReceiveEvent event) {
        var type = event.getPacketType();
        if (type == PacketType.Handshaking.Client.HANDSHAKE) {
            WrapperHandshakingClientHandshake hs = new WrapperHandshakingClientHandshake(event);
            var intention = hs.getIntention();
            // Strictly ignore server-list STATUS pings
            if (intention != WrapperHandshakingClientHandshake.ConnectionIntention.LOGIN
                    && intention != WrapperHandshakingClientHandshake.ConnectionIntention.TRANSFER) {
                return;
            }
            Object channel = event.getChannel();
            if (channel == null) {
                return;
            }
            String ip = "";
            if (event.getAddress() instanceof InetSocketAddress isa && isa.getAddress() != null) {
                ip = IpIntelClassifier.normalizeIp(isa.getAddress().getHostAddress());
            }
            handler.onHandshake(channel, ip, hs.getServerAddress(), hs.getServerPort(), hs.getProtocolVersion());
            return;
        }

        if (type == PacketType.Login.Client.LOGIN_START) {
            WrapperLoginClientLoginStart ls = new WrapperLoginClientLoginStart(event);
            handler.onLoginStart(event.getChannel(), ls.getUsername(), ls.getPlayerUUID().orElse(null));
            return;
        }

        if (type == PacketType.Configuration.Client.CLIENT_SETTINGS) {
            User user = event.getUser();
            handler.onConfigurationStep(event.getChannel(), user != null ? user.getUUID() : null, "CI");
            return;
        }

        if (type == PacketType.Configuration.Client.SELECT_KNOWN_PACKS) {
            User user = event.getUser();
            handler.onConfigurationStep(event.getChannel(), user != null ? user.getUUID() : null, "KP");
            return;
        }

        if (type == PacketType.Configuration.Client.CONFIGURATION_END_ACK) {
            User user = event.getUser();
            handler.onConfigurationStep(event.getChannel(), user != null ? user.getUUID() : null, "CE");
            return;
        }

        if (type == PacketType.Configuration.Client.PLUGIN_MESSAGE) {
            WrapperConfigClientPluginMessage pm = new WrapperConfigClientPluginMessage(event);
            User user = event.getUser();
            UUID uuid = user != null ? user.getUUID() : null;
            String chName = pm.getChannelName();
            if (chName != null && !chName.isBlank()) {
                String cLow = chName.trim().toLowerCase(Locale.ROOT);
                if ("minecraft:brand".equals(cLow) || "mc|brand".equals(cLow)) {
                    handler.onConfigurationStep(event.getChannel(), uuid, "BR");
                } else if ("minecraft:register".equals(cLow) || "register".equals(cLow)) {
                    handler.onConfigurationStep(event.getChannel(), uuid, "RG");
                } else if (!"minecraft:unregister".equals(cLow) && !"unregister".equals(cLow)) {
                    handler.onConfigurationStep(event.getChannel(), uuid, "PL");
                }
            }
            handler.onClientPluginMessage(event.getChannel(), uuid, chName, pm.getData());
            return;
        }

        if (type == PacketType.Play.Client.PLUGIN_MESSAGE) {
            WrapperPlayClientPluginMessage pm = new WrapperPlayClientPluginMessage(event);
            User user = event.getUser();
            UUID uuid = user != null ? user.getUUID() : null;
            handler.onClientPluginMessage(event.getChannel(), uuid, pm.getChannelName(), pm.getData());
            return;
        }

        if (type == PacketType.Play.Client.PLAYER_ROTATION) {
            User user = event.getUser();
            if (user != null && user.getUUID() != null) {
                WrapperPlayClientPlayerRotation rot = new WrapperPlayClientPlayerRotation(event);
                handler.onPlayerRotation(user.getUUID(), rot.getPitch());
            }
            return;
        }

        if (type == PacketType.Play.Client.PLAYER_POSITION_AND_ROTATION) {
            User user = event.getUser();
            if (user != null && user.getUUID() != null) {
                WrapperPlayClientPlayerPositionAndRotation rot = new WrapperPlayClientPlayerPositionAndRotation(event);
                handler.onPlayerRotation(user.getUUID(), rot.getPitch());
            }
        }
    }
}
