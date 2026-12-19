package com.kasper.tracesentinel.bukkit.hook.punishment;

import com.destroystokyo.paper.profile.PlayerProfile;
import com.kasper.tracesentinel.common.ip.IpIntelClassifier;
import io.papermc.paper.ban.BanListType;
import java.net.InetAddress;
import java.util.Date;
import java.util.Set;
import java.util.UUID;
import org.bukkit.BanEntry;
import org.bukkit.Bukkit;
import org.bukkit.ban.IpBanList;
import org.bukkit.ban.ProfileBanList;

/**
 * Paper 1.20.4–26.4.1 safe built-in ban backend using {@link BanListType#PROFILE} and {@link BanListType#IP}.
 */
public final class VanillaBanAdapter implements PunishmentHook {

    @Override
    public BanStatus query(UUID uuid, String name, String currentIp) {
        try {
            if (uuid != null || (name != null && !name.isBlank())) {
                ProfileBanList profileBans = Bukkit.getBanList(BanListType.PROFILE);
                PlayerProfile profile = Bukkit.createProfile(uuid, (name != null && !name.isBlank()) ? name : null);
                BanEntry<com.destroystokyo.paper.profile.PlayerProfile> entry = profileBans.getBanEntry(profile);
                if (isEntryActive(entry)) {
                    String reason = entry.getReason();
                    return new BanStatus(true, reason != null ? reason : "", Set.of());
                }
            }
            String normIp = IpIntelClassifier.normalizeIp(currentIp);
            if (!normIp.isEmpty()) {
                IpBanList ipBans = Bukkit.getBanList(BanListType.IP);
                InetAddress addr = InetAddress.getByName(normIp);
                BanEntry<InetAddress> ipEntry = ipBans.getBanEntry(addr);
                if (isEntryActive(ipEntry)) {
                    String reason = ipEntry.getReason();
                    return new BanStatus(true, reason != null ? reason : "", Set.of());
                }
            }
        } catch (Throwable ignored) {
        }
        return BanStatus.NONE;
    }

    private static boolean isEntryActive(BanEntry<?> entry) {
        if (entry == null) {
            return false;
        }
        Date exp = entry.getExpiration();
        return exp == null || exp.after(new Date());
    }

    @Override
    public String providerName() {
        return "Vanilla";
    }
}
