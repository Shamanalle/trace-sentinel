package com.kasper.tracesentinel.bukkit.hook.auth;

import java.util.Locale;
import java.util.logging.Logger;
import org.bukkit.plugin.Plugin;

/**
 * Selects the active {@link AuthHook} backend according to {@code integrations.auth}.
 * Auto-detection priority: {@code nLogin -> AuthMe -> OnlineMode}.
 */
public final class AuthHookRegistry {

    private AuthHookRegistry() {
    }

    public static AuthHook resolve(Plugin plugin) {
        Logger log = plugin.getLogger();
        String mode = plugin.getConfig().getString("integrations.auth", "auto");
        String norm = mode == null ? "auto" : mode.trim().toLowerCase(Locale.ROOT);

        return switch (norm) {
            case "none", "off", "disabled" -> new NoOpAuthHook();
            case "online-mode", "online", "vanilla", "velocity" -> new OnlineModeAuthAdapter();
            case "nlogin" -> {
                if (NLoginAdapter.isPresent()) {
                    yield new NLoginAdapter();
                }
                log.warning("[Hooks] integrations.auth=nlogin requested, but nLogin is unavailable; falling back to OnlineMode.");
                yield new OnlineModeAuthAdapter();
            }
            case "authme" -> {
                if (AuthMeAdapter.isPresent()) {
                    yield new AuthMeAdapter();
                }
                log.warning("[Hooks] integrations.auth=authme requested, but AuthMe is unavailable; falling back to OnlineMode.");
                yield new OnlineModeAuthAdapter();
            }
            default -> autoDetect();
        };
    }

    private static AuthHook autoDetect() {
        if (NLoginAdapter.isPresent()) {
            return new NLoginAdapter();
        }
        if (AuthMeAdapter.isPresent()) {
            return new AuthMeAdapter();
        }
        return new OnlineModeAuthAdapter();
    }
}
