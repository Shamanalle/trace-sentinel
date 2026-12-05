package com.kasper.tracesentinel.bukkit.hook.voice;

import java.util.UUID;
import java.util.function.Consumer;

/**
 * Fallback voice hook used when Simple Voice Chat is absent or disabled in config.
 */
public final class NoOpVoiceHook implements VoiceHook {

    @Override
    public VoiceState query(UUID uuid) {
        return VoiceState.NONE;
    }

    @Override
    public void start(Consumer<UUID> onUpdate) {
    }

    @Override
    public void shutdown() {
    }

    @Override
    public String providerName() {
        return "None";
    }
}
