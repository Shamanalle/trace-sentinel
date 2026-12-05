package com.kasper.tracesentinel.bukkit.hook.auth;

import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.lang.reflect.Method;
import java.util.UUID;
import java.util.function.Consumer;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.entity.Player;
import org.bukkit.event.Event;
import org.bukkit.event.EventPriority;
import org.bukkit.event.HandlerList;
import org.bukkit.event.Listener;
import org.bukkit.plugin.Plugin;

/**
 * Reflection-safe AuthMeReloaded integration (zero compile-time dependency).
 * NEVER touches password hashes or credential stores.
 */
public final class AuthMeAdapter implements AuthHook {

    private static final String API_CLASS = "fr.xephi.authme.api.v3.AuthMeApi";
    private static final String REGISTER_EVENT_CLASS = "fr.xephi.authme.events.RegisterEvent";

    private volatile boolean initialized = false;
    private volatile boolean available = false;
    private Method getInstanceMethod;
    private Method isRegisteredMethod;
    private Method getLastIpMethod;

    private volatile Listener registeredListener;

    public static boolean isPresent() {
        if (!Bukkit.getPluginManager().isPluginEnabled("AuthMe")) {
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
                this.getInstanceMethod = apiClass.getMethod("getInstance");
                this.isRegisteredMethod = apiClass.getMethod("isRegistered", String.class);
                try {
                    this.getLastIpMethod = apiClass.getMethod("getLastIp", String.class);
                } catch (Throwable ignored) {
                    this.getLastIpMethod = null;
                }
                this.available = true;
            } catch (Throwable ex) {
                this.available = false;
            } finally {
                this.initialized = true;
            }
        }
    }

    @Override
    public boolean isRegistered(String playerName, UUID uuid, boolean failClosed) {
        if (playerName == null || playerName.isBlank()) {
            return false;
        }
        if (!Bukkit.getPluginManager().isPluginEnabled("AuthMe")) {
            return !failClosed;
        }
        ensureInitialized();
        if (!available) {
            return !failClosed;
        }
        try {
            Object api = getInstanceMethod.invoke(null);
            if (api == null) {
                return !failClosed;
            }
            return Boolean.TRUE.equals(isRegisteredMethod.invoke(api, playerName));
        } catch (Throwable ex) {
            return !failClosed;
        }
    }

    @Override
    public AccountInfo queryAccount(String name, UUID uuid) {
        if (name == null || name.isBlank() || !Bukkit.getPluginManager().isPluginEnabled("AuthMe")) {
            return AccountInfo.UNREGISTERED;
        }
        ensureInitialized();
        if (!available) {
            return AccountInfo.UNREGISTERED;
        }
        try {
            Object api = getInstanceMethod.invoke(null);
            if (api == null) {
                return AccountInfo.UNREGISTERED;
            }
            boolean registered = Boolean.TRUE.equals(isRegisteredMethod.invoke(api, name));
            if (!registered) {
                return AccountInfo.UNREGISTERED;
            }
            String lastIp = "";
            if (getLastIpMethod != null) {
                Object ipObj = getLastIpMethod.invoke(api, name);
                if (ipObj instanceof String s && !s.isBlank()) {
                    lastIp = IpIntelClassifier.normalizeIp(s);
                }
            }
            long createdAt = 0L;
            if (uuid != null) {
                OfflinePlayer offline = Bukkit.getOfflinePlayer(uuid);
                long fp = offline.getFirstPlayed();
                if (fp > 0L) {
                    createdAt = fp;
                }
            }
            return new AccountInfo(true, createdAt, lastIp, "", "");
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
        try {
            Class<?> rawClass = Class.forName(REGISTER_EVENT_CLASS);
            if (!Event.class.isAssignableFrom(rawClass)) {
                return;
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
        } catch (Throwable ignored) {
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
        return "AuthMe";
    }
}
