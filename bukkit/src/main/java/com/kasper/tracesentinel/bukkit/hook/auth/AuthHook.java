package com.kasper.tracesentinel.bukkit.hook.auth;

import com.kasper.tracesentinel.bukkit.antiraid.AuthRegistrationChecker;
import java.util.UUID;
import java.util.function.Consumer;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

/**
 * Pluggable authentication adapter supplying pre-login registration verification for Anti-Raid
 * and safe non-secret account metadata (creation timestamp, last IP, Discord/Email links) for forensics.
 *
 * <p>Implementations MUST NEVER read, store, or compare password hashes.
 */
public interface AuthHook extends AuthRegistrationChecker {

    /**
     * Non-secret account metadata used for alt correlation and new-account verification.
     */
    record AccountInfo(
            boolean registered,
            long createdAtMs,
            String lastIp,
            String discordId,
            String email
    ) {
        public static final AccountInfo UNREGISTERED = new AccountInfo(false, 0L, "", "", "");

        public AccountInfo {
            lastIp = lastIp == null ? "" : lastIp;
            discordId = discordId == null ? "" : discordId;
            email = email == null ? "" : email;
        }
    }

    /**
     * Queries non-secret account metadata off the main server thread.
     */
    AccountInfo queryAccount(String name, UUID uuid);

    /**
     * Registers a listener invoking {@code onRegistered} whenever a brand-new account completes registration.
     */
    void registerRegistrationListener(Plugin plugin, Consumer<Player> onRegistered);

    /**
     * Unregisters any listeners created by {@link #registerRegistrationListener}.
     */
    default void shutdown() {
    }

    /**
     * Human-readable provider identifier (e.g. {@code nLogin}, {@code AuthMe}, {@code OnlineMode}).
     */
    String providerName();
}
