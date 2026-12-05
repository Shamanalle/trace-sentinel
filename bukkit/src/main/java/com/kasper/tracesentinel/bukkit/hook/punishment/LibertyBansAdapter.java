package com.kasper.tracesentinel.bukkit.hook.punishment;

import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import org.bukkit.Bukkit;

/**
 * Reflection-safe LibertyBans integration (zero compile-time dependency).
 * Queries active player/IP bans asynchronously via {@code space.arim.libertybans.api.LibertyBans}.
 */
public final class LibertyBansAdapter implements PunishmentHook {

    private static final String LIBERTYBANS_CLASS = "space.arim.libertybans.api.LibertyBans";

    private volatile boolean initialized = false;
    private volatile boolean available = false;
    private Object libertyBansInstance;
    private Method getSelectorMethod;
    private Method selectionBuilderMethod;
    private Method builderTypeMethod;
    private Method builderVictimMethod;
    private Method builderBuildMethod;
    private Method getFirstSpecificPunishmentMethod;
    private Method playerVictimOfMethod;
    private Method addressVictimOfMethod;
    private Method networkAddressOfMethod;
    private Object banPunishmentType;
    private Method punishmentGetReasonMethod;

    public static boolean isPresent() {
        if (!Bukkit.getPluginManager().isPluginEnabled("LibertyBans")) {
            return false;
        }
        try {
            Class.forName(LIBERTYBANS_CLASS);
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
                Class<?> lbClass = Class.forName(LIBERTYBANS_CLASS);
                Object lb = resolveInstance(lbClass);
                if (lb == null) {
                    return;
                }
                this.libertyBansInstance = lb;
                this.getSelectorMethod = lbClass.getMethod("getSelector");
                Object selector = getSelectorMethod.invoke(lb);
                if (selector == null) {
                    return;
                }

                Class<?> selectorClass = selector.getClass();
                this.selectionBuilderMethod = selectorClass.getMethod("selectionByApplicabilityBuilder");
                Object sampleBuilder = selectionBuilderMethod.invoke(selector);

                Class<?> punishmentTypeClass = Class.forName("space.arim.libertybans.api.PunishmentType");
                Object[] typeConstants = punishmentTypeClass.getEnumConstants();
                if (typeConstants != null) {
                    for (Object constant : typeConstants) {
                        if ("BAN".equals(constant.toString())) {
                            this.banPunishmentType = constant;
                            break;
                        }
                    }
                }
                if (this.banPunishmentType == null) {
                    return;
                }

                Class<?> victimClass = Class.forName("space.arim.libertybans.api.Victim");
                Class<?> playerVictimClass = Class.forName("space.arim.libertybans.api.PlayerVictim");
                this.playerVictimOfMethod = playerVictimClass.getMethod("of", UUID.class);

                try {
                    Class<?> netAddrClass = Class.forName("space.arim.libertybans.api.NetworkAddress");
                    Class<?> addrVictimClass = Class.forName("space.arim.libertybans.api.AddressVictim");
                    this.networkAddressOfMethod = netAddrClass.getMethod("of", InetAddress.class);
                    this.addressVictimOfMethod = addrVictimClass.getMethod("of", netAddrClass);
                } catch (Throwable ignored) {
                    this.networkAddressOfMethod = null;
                    this.addressVictimOfMethod = null;
                }

                Class<?> builderClass = sampleBuilder.getClass();
                this.builderTypeMethod = builderClass.getMethod("type", punishmentTypeClass);
                this.builderVictimMethod = builderClass.getMethod("victim", victimClass);
                this.builderBuildMethod = builderClass.getMethod("build");

                Class<?> selectionClass = Class.forName("space.arim.libertybans.api.select.Selection");
                this.getFirstSpecificPunishmentMethod = selectionClass.getMethod("getFirstSpecificPunishment");

                Class<?> punishmentClass = Class.forName("space.arim.libertybans.api.punish.Punishment");
                this.punishmentGetReasonMethod = punishmentClass.getMethod("getReason");

                this.available = true;
            } catch (Throwable ex) {
                this.available = false;
            } finally {
                this.initialized = true;
            }
        }
    }

    private static Object resolveInstance(Class<?> lbClass) {
        try {
            Class<?> omnibusProvider = Class.forName("space.arim.omnibus.OmnibusProvider");
            Object omnibus = omnibusProvider.getMethod("getOmnibus").invoke(null);
            Object registry = omnibus.getClass().getMethod("getRegistry").invoke(omnibus);
            Object opt = registry.getClass().getMethod("getProvider", Class.class).invoke(registry, lbClass);
            if (opt instanceof Optional<?> optional && optional.isPresent()) {
                return optional.get();
            }
        } catch (Throwable ignored) {
        }
        try {
            return Bukkit.getServicesManager().load(lbClass);
        } catch (Throwable ignored) {
            return null;
        }
    }

    @Override
    public BanStatus query(UUID uuid, String name, String currentIp) {
        if (uuid == null || !Bukkit.getPluginManager().isPluginEnabled("LibertyBans")) {
            return BanStatus.NONE;
        }
        ensureInitialized();
        if (!available || libertyBansInstance == null) {
            return BanStatus.NONE;
        }
        try {
            Object selector = getSelectorMethod.invoke(libertyBansInstance);
            if (selector == null) {
                return BanStatus.NONE;
            }
            Object victim = playerVictimOfMethod.invoke(null, uuid);
            BanStatus playerBan = queryVictim(selector, victim);
            if (playerBan.activeBan()) {
                return playerBan;
            }
            String normIp = IpIntelClassifier.normalizeIp(currentIp);
            if (!normIp.isEmpty() && networkAddressOfMethod != null && addressVictimOfMethod != null) {
                Object netAddr = networkAddressOfMethod.invoke(null, InetAddress.getByName(normIp));
                Object addrVictim = addressVictimOfMethod.invoke(null, netAddr);
                return queryVictim(selector, addrVictim);
            }
        } catch (Throwable ignored) {
        }
        return BanStatus.NONE;
    }

    private BanStatus queryVictim(Object selector, Object victim) throws Exception {
        Object builder = selectionBuilderMethod.invoke(selector);
        builder = builderTypeMethod.invoke(builder, banPunishmentType);
        builder = builderVictimMethod.invoke(builder, victim);
        Object selection = builderBuildMethod.invoke(builder);
        Object stageObj = getFirstSpecificPunishmentMethod.invoke(selection);
        if (stageObj instanceof CompletionStage<?> stage) {
            Object result = stage.toCompletableFuture().get(2, TimeUnit.SECONDS);
            if (result instanceof Optional<?> opt && opt.isPresent()) {
                Object punishment = opt.get();
                Object reason = punishmentGetReasonMethod.invoke(punishment);
                return new BanStatus(true, reason != null ? reason.toString() : "", Set.of());
            }
        }
        return BanStatus.NONE;
    }

    @Override
    public String providerName() {
        return "LibertyBans";
    }
}
