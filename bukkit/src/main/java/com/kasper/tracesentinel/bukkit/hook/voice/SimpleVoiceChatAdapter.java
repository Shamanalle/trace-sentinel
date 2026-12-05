package com.kasper.tracesentinel.bukkit.hook.voice;

import de.maxhenkel.voicechat.api.BukkitVoicechatService;
import de.maxhenkel.voicechat.api.VoicechatConnection;
import de.maxhenkel.voicechat.api.VoicechatPlugin;
import de.maxhenkel.voicechat.api.VoicechatServerApi;
import de.maxhenkel.voicechat.api.events.EventRegistration;
import de.maxhenkel.voicechat.api.events.PlayerConnectedEvent;
import de.maxhenkel.voicechat.api.events.VoicechatServerStartedEvent;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import org.bukkit.Bukkit;

/**
 * Isolated Simple Voice Chat presence probe.
 * Loaded ONLY by {@link VoiceHookRegistry} when the {@code voicechat} plugin is present so zero
 * {@link NoClassDefFoundError} occurs on servers without Simple Voice Chat.
 */
public final class SimpleVoiceChatAdapter implements VoiceHook, VoicechatPlugin {

    private volatile VoicechatServerApi serverApi;
    private volatile Consumer<UUID> onUpdateCallback;
    private final Map<UUID, VoiceState> cachedStates = new ConcurrentHashMap<>();

    @Override
    public String getPluginId() {
        return "tracesentinel_probe";
    }

    @Override
    public void start(Consumer<UUID> onUpdate) {
        this.onUpdateCallback = onUpdate;
        BukkitVoicechatService service = Bukkit.getServicesManager().load(BukkitVoicechatService.class);
        if (service != null) {
            service.registerPlugin(this);
        }
    }

    @Override
    public void registerEvents(EventRegistration registration) {
        registration.registerEvent(VoicechatServerStartedEvent.class, ev -> this.serverApi = ev.getVoicechat());
        registration.registerEvent(PlayerConnectedEvent.class, ev -> {
            VoicechatConnection conn = ev.getConnection();
            if (conn != null && conn.getPlayer() != null) {
                UUID uuid = conn.getPlayer().getUuid();
                if (uuid != null) {
                    cachedStates.put(uuid, new VoiceState(conn.isInstalled(), conn.isConnected(), conn.isDisabled()));
                    Consumer<UUID> cb = this.onUpdateCallback;
                    if (cb != null) {
                        cb.accept(uuid);
                    }
                }
            }
        });
    }

    @Override
    public VoiceState query(UUID uuid) {
        if (uuid == null) {
            return VoiceState.NONE;
        }
        VoicechatServerApi api = this.serverApi;
        if (api != null) {
            try {
                VoicechatConnection conn = api.getConnectionOf(uuid);
                if (conn != null) {
                    VoiceState live = new VoiceState(conn.isInstalled(), conn.isConnected(), conn.isDisabled());
                    cachedStates.put(uuid, live);
                    return live;
                }
            } catch (Throwable ignored) {
            }
        }
        return cachedStates.getOrDefault(uuid, VoiceState.NONE);
    }

    @Override
    public void shutdown() {
        this.onUpdateCallback = null;
        this.serverApi = null;
        this.cachedStates.clear();
    }

    @Override
    public String providerName() {
        return "SimpleVoiceChat";
    }
}
