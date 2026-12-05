package com.kasper.tracesentinel.bukkit.hook.voice;

import org.bukkit.Bukkit;
import org.bukkit.plugin.Plugin;

/**
 * Classload-isolated factory for {@link VoiceHook}.
 * Never touches {@link SimpleVoiceChatAdapter} bytecode unless the {@code voicechat} plugin is present.
 */
public final class VoiceHookRegistry {

    private VoiceHookRegistry() {
    }

    public static VoiceHook resolve(Plugin plugin) {
        if (!plugin.getConfig().getBoolean("integrations.simple-voice-chat", true)) {
            return new NoOpVoiceHook();
        }
        if (Bukkit.getPluginManager().getPlugin("voicechat") == null) {
            return new NoOpVoiceHook();
        }
        try {
            Class.forName("de.maxhenkel.voicechat.api.BukkitVoicechatService");
            return new SimpleVoiceChatAdapter();
        } catch (Throwable ex) {
            plugin.getLogger().warning("[Hooks] Simple Voice Chat detected, but API could not be loaded: " + ex.getMessage());
            return new NoOpVoiceHook();
        }
    }
}
