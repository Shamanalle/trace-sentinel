package com.kasper.tracesentinel.bukkit.antiraid;

import java.util.UUID;
import org.bukkit.entity.Player;

/**
 * Callback bridge allowing {@link AntiRaidManager} to enforce shadow-mutes managed by the forensics watchlist.
 */
public interface ShadowMuteProvider {

    boolean isShadowMuted(UUID uuid);

    void logShadowMutedChat(Player player, String channelOrCommand, String message);
}
