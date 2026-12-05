package com.kasper.tracesentinel.bukkit.antiraid;

import java.util.UUID;

/**
 * Pluggable account registration verifier (Online-Mode, AuthMe, nLogin, etc.) used during pre-login raid filtering.
 */
public interface AuthRegistrationChecker {

    /**
     * Checks whether the account is already registered on the server.
     *
     * @param playerName account username
     * @param uuid       login UUID
     * @param failClosed when {@code true} (active raid), backend errors MUST return {@code false}
     * @return {@code true} if the account is recognized as an existing player
     */
    boolean isRegistered(String playerName, UUID uuid, boolean failClosed);
}
