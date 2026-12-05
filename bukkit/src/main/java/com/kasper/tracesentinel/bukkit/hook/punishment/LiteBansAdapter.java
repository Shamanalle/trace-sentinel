package com.kasper.tracesentinel.bukkit.hook.punishment;

import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;
import org.bukkit.Bukkit;

/**
 * Reflection-safe LiteBans integration (zero compile-time dependency).
 * Queries active bans via {@code Database#getBan} and historical IPs from {@code {history}}.
 */
public final class LiteBansAdapter implements PunishmentHook {

    private static final String DATABASE_CLASS = "litebans.api.Database";

    private volatile boolean initialized = false;
    private volatile boolean available = false;
    private Method databaseGetMethod;
    private Method getBanMethod;
    private Method prepareStatementMethod;
    private String anyServerScope = "*";
    private Method entryIsActiveMethod;
    private Method entryGetReasonMethod;

    public static boolean isPresent() {
        if (!Bukkit.getPluginManager().isPluginEnabled("LiteBans")) {
            return false;
        }
        try {
            Class.forName(DATABASE_CLASS);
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
                Class<?> dbClass = Class.forName(DATABASE_CLASS);
                databaseGetMethod = dbClass.getMethod("get");
                getBanMethod = dbClass.getMethod("getBan", UUID.class, String.class, String.class);
                prepareStatementMethod = dbClass.getMethod("prepareStatement", String.class);
                try {
                    Field scopeField = dbClass.getField("ANY_SERVER_SCOPE");
                    Object val = scopeField.get(null);
                    if (val instanceof String s) {
                        anyServerScope = s;
                    }
                } catch (Throwable ignored) {
                }
                Class<?> entryClass = Class.forName("litebans.api.Entry");
                entryIsActiveMethod = entryClass.getMethod("isActive");
                entryGetReasonMethod = entryClass.getMethod("getReason");
                available = true;
            } catch (Throwable ex) {
                available = false;
            } finally {
                initialized = true;
            }
        }
    }

    @Override
    public BanStatus query(UUID uuid, String name, String currentIp) {
        if (uuid == null || !Bukkit.getPluginManager().isPluginEnabled("LiteBans")) {
            return BanStatus.NONE;
        }
        ensureInitialized();
        if (!available) {
            return BanStatus.NONE;
        }
        try {
            Object db = databaseGetMethod.invoke(null);
            if (db == null) {
                return BanStatus.NONE;
            }

            boolean activeBan = false;
            String banReason = "";
            String queryIp = (currentIp != null && !currentIp.isBlank()) ? currentIp : null;
            Object banEntry = getBanMethod.invoke(db, uuid, queryIp, anyServerScope);
            if (banEntry != null) {
                Object activeObj = entryIsActiveMethod.invoke(banEntry);
                if (Boolean.TRUE.equals(activeObj)) {
                    activeBan = true;
                    Object reasonObj = entryGetReasonMethod.invoke(banEntry);
                    banReason = reasonObj != null ? reasonObj.toString() : "";
                }
            }

            Set<String> historyIps = new LinkedHashSet<>();
            Object psObj = prepareStatementMethod.invoke(
                    db,
                    "SELECT DISTINCT ip FROM {history} WHERE uuid = ? ORDER BY date DESC LIMIT 20"
            );
            if (psObj instanceof PreparedStatement ps) {
                try (ps) {
                    ps.setString(1, uuid.toString());
                    try (ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) {
                            String norm = IpIntelClassifier.normalizeIp(rs.getString(1));
                            if (!norm.isEmpty()) {
                                historyIps.add(norm);
                            }
                        }
                    }
                }
            }
            return new BanStatus(activeBan, banReason, historyIps);
        } catch (Throwable ignored) {
            return BanStatus.NONE;
        }
    }

    @Override
    public String providerName() {
        return "LiteBans";
    }
}
