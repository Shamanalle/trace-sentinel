package com.kasper.tracesentinel.bukkit.hook.punishment;

import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.lang.reflect.Method;
import java.util.Set;
import java.util.UUID;
import org.bukkit.Bukkit;

/**
 * Reflection-safe AdvancedBan integration (zero compile-time dependency).
 * Queries active player and IP bans via {@code me.leoko.advancedban.manager.PunishmentManager}.
 */
public final class AdvancedBanAdapter implements PunishmentHook {

    private static final String MANAGER_CLASS = "me.leoko.advancedban.manager.PunishmentManager";

    private volatile boolean initialized = false;
    private volatile boolean available = false;
    private Method managerGetMethod;
    private Method getBanMethod;
    private Method uuidManagerGetMethod;
    private Method uuidManagerGetUuidMethod;
    private Method punishmentGetReasonMethod;
    private Method punishmentIsExpiredMethod;

    public static boolean isPresent() {
        if (!Bukkit.getPluginManager().isPluginEnabled("AdvancedBan")) {
            return false;
        }
        try {
            Class.forName(MANAGER_CLASS);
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
                Class<?> mgrClass = Class.forName(MANAGER_CLASS);
                this.managerGetMethod = mgrClass.getMethod("get");
                this.getBanMethod = mgrClass.getMethod("getBan", String.class);

                try {
                    Class<?> uuidMgrClass = Class.forName("me.leoko.advancedban.manager.UUIDManager");
                    this.uuidManagerGetMethod = uuidMgrClass.getMethod("get");
                    this.uuidManagerGetUuidMethod = uuidMgrClass.getMethod("getUUID", String.class);
                } catch (Throwable ignored) {
                    this.uuidManagerGetMethod = null;
                    this.uuidManagerGetUuidMethod = null;
                }

                Class<?> punishmentClass = Class.forName("me.leoko.advancedban.utils.Punishment");
                this.punishmentGetReasonMethod = punishmentClass.getMethod("getReason");
                try {
                    this.punishmentIsExpiredMethod = punishmentClass.getMethod("isExpired");
                } catch (Throwable ignored) {
                    this.punishmentIsExpiredMethod = null;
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
    public BanStatus query(UUID uuid, String name, String currentIp) {
        if (!Bukkit.getPluginManager().isPluginEnabled("AdvancedBan")) {
            return BanStatus.NONE;
        }
        ensureInitialized();
        if (!available) {
            return BanStatus.NONE;
        }
        try {
            Object pm = managerGetMethod.invoke(null);
            if (pm == null) {
                return BanStatus.NONE;
            }

            if (name != null && !name.isBlank() && uuidManagerGetMethod != null && uuidManagerGetUuidMethod != null) {
                Object um = uuidManagerGetMethod.invoke(null);
                if (um != null) {
                    Object mapped = uuidManagerGetUuidMethod.invoke(um, name);
                    if (mapped instanceof String s && !s.isBlank()) {
                        BanStatus byMapped = checkKey(pm, s);
                        if (byMapped.activeBan()) {
                            return byMapped;
                        }
                    }
                }
            }

            if (uuid != null) {
                BanStatus byCompact = checkKey(pm, uuid.toString().replace("-", ""));
                if (byCompact.activeBan()) {
                    return byCompact;
                }
                BanStatus byDashed = checkKey(pm, uuid.toString());
                if (byDashed.activeBan()) {
                    return byDashed;
                }
            }

            String normIp = IpIntelClassifier.normalizeIp(currentIp);
            if (!normIp.isEmpty()) {
                return checkKey(pm, normIp);
            }
        } catch (Throwable ignored) {
        }
        return BanStatus.NONE;
    }

    private BanStatus checkKey(Object pm, String key) throws Exception {
        Object punishment = getBanMethod.invoke(pm, key);
        if (punishment == null) {
            return BanStatus.NONE;
        }
        if (punishmentIsExpiredMethod != null && Boolean.TRUE.equals(punishmentIsExpiredMethod.invoke(punishment))) {
            return BanStatus.NONE;
        }
        Object reason = punishmentGetReasonMethod.invoke(punishment);
        return new BanStatus(true, reason != null ? reason.toString() : "", Set.of());
    }

    @Override
    public String providerName() {
        return "AdvancedBan";
    }
}
