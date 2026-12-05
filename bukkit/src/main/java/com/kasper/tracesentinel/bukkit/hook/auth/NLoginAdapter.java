package com.kasper.tracesentinel.bukkit.hook.auth;

import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.lang.reflect.Method;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.Event;
import org.bukkit.event.EventPriority;
import org.bukkit.event.HandlerList;
import org.bukkit.event.Listener;
import org.bukkit.plugin.Plugin;

/**
 * Reflection-safe nLogin integration (zero compile-time dependency).
 * NEVER reads, logs, or compares password hashes.
 */
public final class NLoginAdapter implements AuthHook {

    private static final String API_CLASS = "com.nickuc.login.api.nLoginAPI";
    private static final String[] REGISTER_EVENT_CLASSES = {
            "com.nickuc.login.api.event.bukkit.auth.RegisterEvent",
            "com.nickuc.login.api.event.bukkit.RegisterEvent"
    };

    private volatile boolean initialized = false;
    private volatile boolean available = false;
    private Method getApiMethod;
    private Method isAvailableMethod;
    private Method getAccountMethod;
    private Method identityOfKnownNameMethod;
    private Method getCreationDateMethod;
    private Method getLastIpMethod;
    private Method getDiscordIdMethod;
    private Method getEmailMethod;

    private volatile Listener registeredListener;

    public static boolean isPresent() {
        if (!Bukkit.getPluginManager().isPluginEnabled("nLogin")) {
            return false;
        }
        try {
            Class.forName(API_CLASS);
            return true;
        } catch (Throwable ex) {
            return false;
        }
    }

    private void ensureInitialized() {
        if (initialized) {
            return;
        }
        synchronized (this) {
            if (initialized) {
                return;
            }
            try {
                Class<?> apiClass = Class.forName(API_CLASS);
                Class<?> identityClass = Class.forName("com.nickuc.login.api.types.Identity");
                Class<?> accountDataClass = Class.forName("com.nickuc.login.api.types.AccountData");

                this.getApiMethod = apiClass.getMethod("getApi");
                this.isAvailableMethod = apiClass.getMethod("isAvailable");
                this.getAccountMethod = apiClass.getMethod("getAccount", identityClass);
                this.identityOfKnownNameMethod = identityClass.getMethod("ofKnownName", String.class);

                this.getCreationDateMethod = findOptionalMethod(accountDataClass, "getCreationDate");
                this.getLastIpMethod = findOptionalMethod(accountDataClass, "getLastIP");
                this.getDiscordIdMethod = findOptionalMethod(accountDataClass, "getDiscordId");
                this.getEmailMethod = findOptionalMethod(accountDataClass, "getEmail");
                this.available = true;
            } catch (Throwable ex) {
                this.available = false;
            } finally {
                this.initialized = true;
            }
        }
    }

    private static Method findOptionalMethod(Class<?> cls, String name) {
        try {
            return cls.getMethod(name);
        } catch (Throwable ex) {
            return null;
        }
    }

    @Override
    public boolean isRegistered(String playerName, UUID uuid, boolean failClosed) {
        if (playerName == null || playerName.isBlank()) {
            return false;
        }
        if (!Bukkit.getPluginManager().isPluginEnabled("nLogin")) {
            return !failClosed;
        }
        ensureInitialized();
        if (!available) {
            return !failClosed;
        }
        try {
            Object api = getApiMethod.invoke(null);
            if (api == null || !Boolean.TRUE.equals(isAvailableMethod.invoke(api))) {
                return !failClosed;
            }
            Object identity = identityOfKnownNameMethod.invoke(null, playerName);
            Object opt = getAccountMethod.invoke(api, identity);
            return opt instanceof Optional<?> optional && optional.isPresent();
        } catch (Throwable ex) {
            return !failClosed;
        }
    }

    @Override
    public AccountInfo queryAccount(String name, UUID uuid) {
        if (name == null || name.isBlank() || !Bukkit.getPluginManager().isPluginEnabled("nLogin")) {
            return AccountInfo.UNREGISTERED;
        }
        ensureInitialized();
        if (!available) {
            return AccountInfo.UNREGISTERED;
        }
        try {
            Object api = getApiMethod.invoke(null);
            if (api == null || !Boolean.TRUE.equals(isAvailableMethod.invoke(api))) {
                return AccountInfo.UNREGISTERED;
            }
            Object identity = identityOfKnownNameMethod.invoke(null, name);
            Object opt = getAccountMethod.invoke(api, identity);
            if (!(opt instanceof Optional<?> optional) || optional.isEmpty()) {
                return AccountInfo.UNREGISTERED;
            }
            Object data = optional.get();

            long createdAt = 0L;
            if (getCreationDateMethod != null) {
                Object createdObj = getCreationDateMethod.invoke(data);
                if (createdObj instanceof Instant inst && inst.toEpochMilli() > 0L) {
                    createdAt = inst.toEpochMilli();
                }
            }

            String lastIp = "";
            if (getLastIpMethod != null) {
                Object ipObj = getLastIpMethod.invoke(data);
                if (ipObj instanceof String s && !s.isBlank()) {
                    lastIp = IpIntelClassifier.normalizeIp(s);
                }
            }

            String discordId = "";
            if (getDiscordIdMethod != null) {
                Object discObj = getDiscordIdMethod.invoke(data);
                if (discObj instanceof Optional<?> discOpt && discOpt.isPresent()) {
                    String s = discOpt.get().toString().trim();
                    if (!s.isEmpty()) {
                        discordId = s;
                    }
                }
            }

            String email = "";
            if (getEmailMethod != null) {
                Object mailObj = getEmailMethod.invoke(data);
                if (mailObj instanceof Optional<?> mailOpt && mailOpt.isPresent()) {
                    String s = mailOpt.get().toString().trim().toLowerCase(Locale.ROOT);
                    if (!s.isEmpty()) {
                        email = s;
                    }
                }
            }

            return new AccountInfo(true, createdAt, lastIp, discordId, email);
        } catch (Throwable ex) {
            return AccountInfo.UNREGISTERED;
        }
    }

    @Override
    public void registerRegistrationListener(Plugin plugin, Consumer<Player> onRegistered) {
        shutdown();
        if (plugin == null || onRegistered == null) {
            return;
        }
        for (String className : REGISTER_EVENT_CLASSES) {
            try {
                Class<?> rawClass = Class.forName(className);
                if (!Event.class.isAssignableFrom(rawClass)) {
                    continue;
                }
                Class<? extends Event> eventClass = rawClass.asSubclass(Event.class);
                Method getPlayerMethod = eventClass.getMethod("getPlayer");
                Listener listener = new Listener() {
                };
                Bukkit.getPluginManager().registerEvent(
                        eventClass,
                        listener,
                        EventPriority.MONITOR,
                        (l, event) -> {
                            if (!eventClass.isInstance(event)) {
                                return;
                            }
                            try {
                                Object pObj = getPlayerMethod.invoke(event);
                                if (pObj instanceof Player player) {
                                    onRegistered.accept(player);
                                }
                            } catch (Throwable ignored) {
                            }
                        },
                        plugin,
                        true
                );
                this.registeredListener = listener;
                return;
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    public void shutdown() {
        Listener listener = this.registeredListener;
        this.registeredListener = null;
        if (listener != null) {
            HandlerList.unregisterAll(listener);
        }
    }

    @Override
    public String providerName() {
        return "nLogin";
    }
}
