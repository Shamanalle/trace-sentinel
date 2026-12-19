package com.kasper.tracesentinel.bukkit.ui;

import java.util.ArrayList;
import java.util.List;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.event.HoverEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;
import org.bukkit.Material;
import org.bukkit.inventory.Inventory;
import org.bukkit.inventory.ItemFlag;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.ItemMeta;

/**
 * Shared chat typography, interactive pills, disconnect screens, and inventory helpers for TraceSentinel.
 * Fully compatible with Paper and Purpur 1.20.4 through 26.4.1.
 */
public final class ChatUi {

    public static final TextColor GOLD = TextColor.fromHexString("#FFE082");
    public static final TextColor GUI_TITLE = TextColor.fromHexString("#D97706");
    public static final TextColor AMBER = TextColor.fromHexString("#E08A1E");
    public static final TextColor SAND = TextColor.fromHexString("#DCD5CB");
    public static final TextColor MUTED = TextColor.fromHexString("#9E9589");
    public static final TextColor RAIL = NamedTextColor.DARK_GRAY;
    public static final TextColor MINT = TextColor.fromHexString("#6EE7B7");
    public static final TextColor CYAN = TextColor.fromHexString("#A9DFFF");
    public static final TextColor CORAL = TextColor.fromHexString("#FF8080");

    private ChatUi() {
    }

    public static Component header(String icon, String title, String subtitle) {
        Component sub = (subtitle != null && !subtitle.isBlank())
                ? Component.text(subtitle, SAND)
                : null;
        return header(icon, title, sub);
    }

    public static Component header(String icon, String title, Component subtitle) {
        String marker = (icon != null && !icon.isBlank()) ? icon : "▋";
        Component comp = Component.text(marker + " ", GOLD)
                .append(Component.text(title != null ? title : "", GOLD));
        if (subtitle != null) {
            comp = comp.append(Component.text(" · ", RAIL))
                    .append(subtitle.decoration(TextDecoration.BOLD, TextDecoration.State.FALSE));
        }
        return comp;
    }

    public static Component rail(String label, Component value) {
        return Component.text("│ ", RAIL)
                .append(Component.text((label != null ? label : "") + " ", SAND))
                .append(Component.text("· ", RAIL))
                .append((value != null ? value : Component.empty())
                        .decoration(TextDecoration.BOLD, TextDecoration.State.FALSE));
    }

    public static Component rail(String label, String value, TextColor valueColor) {
        return rail(label, Component.text(value != null ? value : "", valueColor != null ? valueColor : SAND));
    }

    public static Component railText(Component body) {
        return Component.text("│ ", RAIL).append(body != null ? body : Component.empty());
    }

    public static Component railText(String text, TextColor color) {
        return Component.text("│ ", RAIL)
                .append(Component.text(text != null ? text : "", color != null ? color : SAND));
    }

    @SuppressWarnings("rawtypes")
    public static Component pill(String label, TextColor color, ClickEvent click, Component hover) {
        Component comp = Component.text("[" + (label != null ? label : "") + "]", color != null ? color : CYAN);
        if (click != null) {
            comp = comp.clickEvent(click);
        }
        if (hover != null) {
            comp = comp.hoverEvent(HoverEvent.showText(hover));
        }
        return comp;
    }

    public static Component pillRun(String label, TextColor color, String command, String hoverText) {
        return pill(label, color, ClickEvent.runCommand(command), Component.text(hoverText != null ? hoverText : "", SAND));
    }

    public static Component pillSuggest(String label, TextColor color, String command, String hoverText) {
        return pill(label, color, ClickEvent.suggestCommand(command), Component.text(hoverText != null ? hoverText : "", SAND));
    }

    public static Component pillUrl(String label, TextColor color, String url, String hoverText) {
        return pill(label, color, ClickEvent.openUrl(url), Component.text(hoverText != null ? hoverText : "", SAND));
    }

    public static Component pillCopy(String label, TextColor color, String textToCopy, String hoverText) {
        return pill(label, color, ClickEvent.copyToClipboard(textToCopy), Component.text(hoverText != null ? hoverText : "", SAND));
    }

    public static Component actions(Component... pills) {
        Component row = Component.text("│ ", RAIL);
        boolean first = true;
        if (pills != null) {
            for (Component pill : pills) {
                if (pill == null) {
                    continue;
                }
                if (!first) {
                    row = row.append(Component.text("  "));
                }
                row = row.append(pill);
                first = false;
            }
        }
        return row;
    }

    public static Component helpLine(String cmd, String desc) {
        return helpLine(cmd, desc, "Click to suggest");
    }

    public static Component helpLine(String cmd, String desc, String hoverPrefix) {
        String safeCmd = cmd != null ? cmd : "";
        String[] parts = safeCmd.trim().split("\\s+");
        String base = parts.length >= 2 ? (parts[0] + " " + parts[1]) : safeCmd.trim();
        String hoverText = (hoverPrefix != null && !hoverPrefix.isBlank())
                ? hoverPrefix + " " + base
                : base;
        return Component.text("│ ", RAIL)
                .append(Component.text(safeCmd, CYAN)
                        .clickEvent(ClickEvent.suggestCommand(base + " "))
                        .hoverEvent(HoverEvent.showText(Component.text(hoverText, SAND))))
                .append(Component.text(" · ", RAIL))
                .append(Component.text(desc != null ? desc : "", SAND));
    }

    /**
     * Renders a branded TraceSentinel disconnect / pre-login block screen.
     */
    public static Component disconnectScreen(String title, String body) {
        String safeTitle = (title != null && !title.isBlank()) ? title : "ACCESS RESTRICTED";
        String safeBody = (body != null && !body.isBlank()) ? body : "";
        Component out = Component.empty()
                .append(Component.text("━━━ ", RAIL))
                .append(Component.text("TRACESENTINEL", GOLD, TextDecoration.BOLD))
                .append(Component.text(" ━━━", RAIL))
                .append(Component.newline())
                .append(Component.newline())
                .append(Component.text(safeTitle, CORAL, TextDecoration.BOLD));
        if (!safeBody.isEmpty()) {
            out = out.append(Component.newline())
                    .append(Component.newline())
                    .append(Component.text(safeBody, SAND));
        }
        return out;
    }

    public static Component clean(Component c) {
        return (c != null ? c : Component.empty()).decorationIfAbsent(TextDecoration.ITALIC, TextDecoration.State.FALSE);
    }

    public static List<Component> cleanLore(List<Component> raw) {
        if (raw == null || raw.isEmpty()) {
            return List.of();
        }
        List<Component> out = new ArrayList<>(raw.size());
        for (Component c : raw) {
            out.add(clean(c));
        }
        return out;
    }

    public static Component guiTitle(String title, TextColor color) {
        return clean(Component.text("▸ ", NamedTextColor.DARK_GRAY)
                .append(Component.text(title != null ? title : "", color != null ? color : GUI_TITLE)));
    }

    public static Component loreRail(String label, String value, TextColor valueColor) {
        return Component.text("│ ", RAIL)
                .append(Component.text((label != null ? label : "") + " ", SAND))
                .append(Component.text("· ", RAIL))
                .append(Component.text(value != null ? value : "", valueColor != null ? valueColor : SAND));
    }

    public static Component loreAction(String key, String desc) {
        return Component.text("▶ ", GOLD)
                .append(Component.text((key != null ? key : "") + " ", SAND))
                .append(Component.text("· ", RAIL))
                .append(Component.text(desc != null ? desc : "", NamedTextColor.WHITE));
    }

    public static Component loreSecondaryAction(String key, String desc) {
        return Component.text("▶ ", CYAN)
                .append(Component.text((key != null ? key : "") + " ", SAND))
                .append(Component.text("· ", RAIL))
                .append(Component.text(desc != null ? desc : "", NamedTextColor.WHITE));
    }

    public static ItemStack blankPane(Material mat) {
        ItemStack pane = new ItemStack(mat);
        ItemMeta meta = pane.getItemMeta();
        if (meta != null) {
            meta.displayName(clean(Component.text(" ")));
            meta.addItemFlags(ItemFlag.HIDE_ATTRIBUTES);
            pane.setItemMeta(meta);
        }
        return pane;
    }

    public static void fillOrangeGray54(Inventory inv) {
        ItemStack border = blankPane(Material.ORANGE_STAINED_GLASS_PANE);
        ItemStack inner = blankPane(Material.GRAY_STAINED_GLASS_PANE);
        for (int i = 0; i < 54; i++) {
            inv.setItem(i, border);
        }
        for (int i = 10; i <= 43; i++) {
            int col = i % 9;
            if (col >= 1 && col <= 7) {
                inv.setItem(i, inner);
            }
        }
    }

    public static ItemStack guiButton(Material mat, Component name, List<Component> lore, boolean highlight) {
        ItemStack stack = new ItemStack(mat);
        ItemMeta meta = stack.getItemMeta();
        if (meta != null) {
            Component title = clean(name);
            if (highlight) {
                title = title.decoration(TextDecoration.BOLD, TextDecoration.State.TRUE);
            }
            meta.displayName(title);
            if (lore != null && !lore.isEmpty()) {
                meta.lore(cleanLore(lore));
            }
            meta.addItemFlags(ItemFlag.HIDE_ATTRIBUTES);
            stack.setItemMeta(meta);
        }
        return stack;
    }
}
