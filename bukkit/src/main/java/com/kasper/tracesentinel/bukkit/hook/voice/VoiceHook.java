package com.kasper.tracesentinel.bukkit.hook.voice;

import java.util.UUID;
import java.util.function.Consumer;

/**
 * Pluggable voice-mod presence probe supplying client voice-mod installation and live connection state.
 */
public interface VoiceHook {

    record VoiceState(boolean installed, boolean connected, boolean disabled) {
        public static final VoiceState NONE = new VoiceState(false, false, false);
    }

    VoiceState query(UUID uuid);

    void start(Consumer<UUID> onUpdate);

    void shutdown();

    String providerName();
}
