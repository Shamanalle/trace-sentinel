<p align="center"><img src="docs/images/social-preview.png" width="840" alt="TraceSentinel — Biometric alt-account forensics, global IP/ASN intelligence, and fail-closed Anti-Raid for Paper and Purpur"></p>

<p align="center"><b>English</b> · <a href="README.ru.md">Русский</a></p>

<p align="center">Biometric alt-account forensics, rarity-weighted client correlation with anti-false-positive safeguards, global IP/ASN/rDNS &amp; latency verification, stealth OP-only commands, and multi-layer fail-closed Anti-Raid for Paper and Purpur (<code>1.20.4 – 26.3</code>).</p>

<p align="center">
<a href="https://github.com/Shamanalle/trace-sentinel/releases"><img src="https://img.shields.io/github/v/release/Shamanalle/trace-sentinel?include_prereleases&logo=github&color=brightgreen" alt="Release"></a>
<a href="#versions-and-files"><img src="https://img.shields.io/badge/Minecraft-1.20.4%20%E2%80%93%2026.3-blue.svg" alt="Minecraft 1.20.4 – 26.3"></a>
<a href="#versions-and-files"><img src="https://img.shields.io/badge/loaders-Paper%20%C2%B7%20Purpur-6d4aff.svg" alt="Loaders"></a>
<a href="https://github.com/Shamanalle/trace-sentinel/actions/workflows/ingame.yml"><img src="https://img.shields.io/badge/in--game_tests-passing-brightgreen.svg" alt="In-game tests"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
</p>

Traditional IP-check plugins stop working the moment a banned player turns on a VPN or residential proxy — or worse, falsely flag innocent siblings on shared home Wi-Fi, dormitories, and mobile CGNAT carriers. **TraceSentinel** brings multi-signal alt forensics and bot-raid defense together with **zero main-thread or Netty blocking**:

- **Biometric mouse-sensitivity profiling.** Estimates each player's real mouse sensitivity directly from normal camera movement, resolving common harmonic ambiguity and filtering out teleports, vehicles, world switches, and zoom with zero hot-path allocations.
- **Rarity-weighted alt correlation & anti-false-positive safeguards.** Automatically down-weights common defaults across your server's own player base while highlighting rare shared combinations (mod channels, non-default settings, sensitivity, handshake patterns, resource-pack timings, baseline latency, and adaptive play-hour timezones). Built-in counter-signals protect simultaneously active players on shared Wi-Fi, discount mobile CGNAT / residential proxy / VPN pools, and handle residential geography safely.
- **Global IP / ASN / rDNS intelligence & physical Geo ↔ RTT checks.** Ships with extensible rules covering US, EU, APAC, and CIS carriers, residential branch cities (`rdns-cities.yml`), Tor exits, and VPN/VPS providers (`asn-rules.yml`), combines dual-provider geolocation with quota-governed residential proxy detection, cross-checks geographic distance against stable ping while ignoring noisy Wi-Fi or mobile lag, and alerts staff on fresh-join surges from a single subnet or ASN.
- **Protocol & resource-pack anomaly checks.** Profiles login packet ordering and resource-pack apply timings to flag automated bot clients and spoofed instant pack loads, with built-in compatibility safeguards for older versions, protocol translators, and Bedrock players.
- **Stealth OP-only forensics, dossier exports & Discord webhooks.** Cloaks investigation commands from non-OP staff as unknown commands, exports structured JSON/Markdown dossiers, and delivers asynchronous Discord alerts with rate-limit backoff.
- **Multi-layer fail-closed Anti-Raid.** Protects pre-login traffic before it reaches your auth database, automatically engages raid shield mode during bot waves while letting existing players join freely, and adds fresh-join chat quarantine plus homoglyph-aware cross-account anti-spam.

> **Strictly defensive protocol & network telemetry:** TraceSentinel processes only standard Minecraft network packets, public IP/ASN routing metadata, and server-side gameplay timings for ban-evasion and bot-raid mitigation. It never collects personal data (PII), hardware serials, or client filesystem details, and requires nothing installed on player clients.

## In-game preview

Clean interactive chat cards with clickable action pills (`[Alts]`, `[IP Intel]`, `[Compare]`, `[Shadow Mute]`, `[Export]`):

```text
▋ Profile Alex_94 · Online · joins: 12
│ IP Address · 198.51.100.42 (2 total)
│ Network · Dynamic Residential ISP · DE / Frankfurt (rDNS)
│ Ping (RTT) · min 24 / med 27 ms (±2)
│ Timezone (act.) · ~UTC+1 (82%) · IP UTC+1
│ Client · fabric · proto 767
│ Mods · 3 mod(s) (hover) · voice connected
│ Mouse Sens · 73% (conf 97%, n=100)
│ Cluster · 2 accts · contains ban
│ [Alts]  [IP Intel]  [Shadow Mute]  [Export]
```

```text
▋ Anti-Raid Defense · Enabled
│ Mode · RAID ACTIVE (9 min left)
│ Reason · New-IP surge
│ Blocked Logins · 142
│ Blocked Chat · 19
│ Kicked Bots · 14
│ Flags · IPs · 14 accts · 38 IPs
│ [Disable Shield]  [Purge]
```

## Contents

- [Quick start](#quick-start)
- [Architecture & capabilities](#architecture--capabilities)
- [Versions and files](#versions-and-files)
- [Commands and permissions](#commands-and-permissions)
- [Configuration](#configuration)
- [Soft-depend integrations & PlaceholderAPI](#soft-depend-integrations--placeholderapi)
- [Public Developer API](#public-developer-api)
- [Questions and problems](#questions-and-problems)
- [Building](#building)
- [License](#license)

## Quick start

1. Drop `TraceSentinel-*.jar` into your server's `plugins/` folder (requires **Paper** or **Purpur** `1.20.4 – 26.3` on **Java 21**).
2. *(Recommended)* Install [PacketEvents](https://modrinth.com/plugin/packetevents) to unlock mouse-sensitivity profiling, login sequence signatures, pre-join handshake hostnames, and true C2S mod-channel capture. Anti-Raid, IP/ASN/rDNS intelligence, Geo ↔ RTT checks, and standard profile correlation still run with zero dependencies when PacketEvents is absent.
3. Start the server. Tune `plugins/TraceSentinel/config.yml` (language `en_US` or `ru_RU`, Discord webhook, stealth mode, and server-specific thresholds) and reload live with `/trace reload`.
4. Run `/trace profile <player>`, `/trace alts <player>`, `/trace suspects`, or `/antiraid status` from the console or as an operator.

## Architecture & capabilities

### 1. Biometric mouse-sensitivity profiling
TraceSentinel models vanilla camera-rotation quantization from incoming movement packets to recover each player's underlying sensitivity setting, resolving harmonic ambiguity and stabilizing estimates across multiple sessions. Non-mouse artifacts (server teleports, world switches, vehicles, and zoom) are filtered automatically, and packet sampling runs without heap allocations on the Netty hot path.

### 2. Rarity-weighted alt correlation, activity timezones & cluster graph
Universal client defaults carry almost no distinguishing power. TraceSentinel continuously measures feature frequency across your server's own profile corpus (Inverse Document Frequency), ensuring common setups contribute near zero while genuinely unusual shared combinations — custom mod channels, non-default settings, sensitivity, connect hostnames, login sequence signatures, resource-pack timings, baseline latency, and adaptive play-hour timezones — surface explainable matches.

- **Region-agnostic activity timezones:** Infers each account's likely UTC offset from diurnal activity patterns, dynamically discounts your server's dominant regional timezone (US, EU, APAC, CIS), and highlights major discrepancies against the IP's timezone in `/trace profile`.
- **Built-in anti-false-positive safeguards:**
  1. **Simultaneous active play separation:** Accounts actively playing together on shared home networks (such as siblings on the same Wi-Fi) are automatically recognized and separated rather than falsely flagged as alts, unless backed by a deterministic account link or manual staff override.
  2. **Shared-pool discounting:** Mobile CGNAT carriers, residential proxy relays, and VPN/hosting exit nodes carry sharply reduced IP weight and decay further as more accounts share the same pool.
  3. **Safe geographic checks:** Geographic contradictions apply only between clean residential ISPs (preferring ISP rDNS branch cities when available) and turn off automatically whenever VPNs, proxies, hosting nodes, or mobile carriers are involved.
- **Connected-component alt clusters:** Strong pairwise links are grouped into alt clusters so staff can immediately see multi-account ban-evasion rings even across throwaway intermediate accounts.

### 3. Global IP / ASN / rDNS intelligence, physical Geo ↔ RTT & residential proxy detection
- **Worldwide carrier, cloud & Tor rules (`asn-rules.yml`):** Curated rules for US, EU, APAC, and CIS mobile CGNAT carriers, residential broadband ISPs, Tor exit nodes, and major VPN/VPS providers — freely extensible in `plugins/TraceSentinel/asn-rules.yml`.
- **Global rDNS branch-city parser (`rdns-cities.yml`):** Extracts residential ISP branch cities across North America, Europe/UK, APAC, and CIS. Short branch/IATA codes are strictly scoped to regional ISP domain markers and never trigger on hosting or VPN hostnames.
- **Physical `Geo ↔ RTT` verification:** Samples player ping into a non-blocking statistical profile (median, baseline minimum, and jitter; reset on IP change) and compares it against server-to-IP distance. Automatically distinguishes hidden tunnels from unstable Wi-Fi or cellular lag via jitter immunity. Supports one-shot async server coordinate detection (`server-location: "auto"`) or manual `server-lat` / `server-lon` behind proxies (TCPShield / Velocity).
- **Resilient lookups & surge tracking:** Dual-provider geolocation with automatic fallback, rate limiting that never caches transient failures long-term, optional quota-governed residential proxy detection (with anti-false-positive filtering for clean home ISPs, plus deep on-demand inspection via `/trace ip <target>`), and bounded sliding-window surge alerts for `/20` subnets and ASNs.

### 4. Protocol anomalies, non-blocking SQLite WAL, exports & webhooks
- **Login & resource-pack anomaly checks:** Captures login packet-order signatures (searchable via `hs:` and `city:` in `/trace search`) and flags missing client signals, brand spoofing, and impossibly fast spoofed resource-pack applies while safeguarding older protocol versions, protocol translators, and Bedrock players.
- **Non-blocking persistence:** SQLite runs in WAL mode on a single dedicated background writer thread with bounded queues, async log tailing, and automatic zero-loss schema upgrades between versions.
- **Dossier exports & Discord webhooks:** `/trace export <player> [json|md]` writes full structured reports to `plugins/TraceSentinel/exports/`. Asynchronous Discord webhook embeds support configurable per-event toggles and automatic `HTTP 429` retry handling.

### 5. Stealth OP-only forensics mode
With `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and optional external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are stripped from tab-completion and return a standard unknown-command response to non-OP players and lower-tier staff.

### 6. Multi-layer fail-closed Anti-Raid
- **Fail-closed raid shield:** Automatically activates during surges of unregistered IPs or mass registrations. Existing players continue joining normally via cached registration lookups while flood traffic is rejected before touching your auth database, with automatic wave extension during sustained attacks.
- **Pre-login flood & chat defense:** Constant-time per-IP flood limiting, soft fresh-join chat quarantine (configurable delay and spawn movement), blocked-symbol filtering, and cross-account anti-spam across chat and private-message commands with homoglyph normalization and randomized-tail detection.

## Versions and files

| Platform | Minecraft | File | Java | Notes |
|---|---|---|---|---|
| **Paper / Purpur** | `1.20.4 – 26.3` | `TraceSentinel-….jar` | 21+ | Zero required dependencies; [PacketEvents](https://modrinth.com/plugin/packetevents) recommended for mouse profiling, login signatures & C2S mod channels |

- **Server-only plugin:** vanilla and modded clients join normally without installing anything.
- **Modular `:common` core:** correlation, biometrics, IP/rDNS/Geo-RTT intelligence, SQLite WAL storage, Anti-Raid core, dossier exporter, and Discord webhooks have zero Bukkit imports.

## Commands and permissions

### Forensics (`/trace`, aliases: `/fp`, `/fingerprint`, `/fcheck`, `/tracesentinel`)

| Command | Description |
|---|---|
| `/trace profile <player>` | Full player dossier (IP, rDNS city, ASN, RTT & Geo check, estimated timezone, handshake signature, mods, mouse sensitivity, pack cache, cluster) |
| `/trace alts <player> [all]` | Connected-component alt cluster and ranked correlation scores |
| `/trace compare <p1> <p2>` | Detailed supporting signals and anti-FP counter-signals for a pair |
| `/trace suspects [limit]` | Server-wide leaderboard of high-probability alt pairs |
| `/trace search <key:value>` | Search across all profiles (`ip:`, `subnet:`, `asn:`, `mod:`, `brand:`, `host:`, `sens:`, `hash:`, `hs:`, `handshake:`, `city:`, `rdns:`) |
| `/trace link <p1> <p2> [reason\|clear]` | Manually confirm two accounts as the same person (or clear override) |
| `/trace unlink <p1> <p2> [reason\|clear]` | Manually mark two accounts as different people (e.g., family/siblings) |
| `/trace ip <player\|ip>` | Deep IP geolocation, rDNS city, ASN, residential proxy risk, surge status & Geo-RTT check |
| `/trace recent [limit]` | Most recent joins with spoof/VPN/cache indicators |
| `/trace log [lines]` | Async tail of `forensics.log` |
| `/trace watch list\|add\|remove ...` | Manage watchlist rules (`nick:`, `ip:`, `subnet:`, `asn:`, `mod:`, `hash:`) with `alert`, `mute` (shadow-mute), or `kick` |
| `/trace export <player> [json\|md]` | Export a full dossier to JSON or Markdown |
| `/trace reload` | Reload `config.yml`, custom `asn-rules.yml`, `rdns-cities.yml`, and active language file |

### Anti-Raid (`/antiraid`, alias: `/ar`)

| Command | Description |
|---|---|
| `/antiraid status` | Active raid state, remaining shield time, blocked logins/chat, kicked bots, and flagged IP counters |
| `/antiraid on [minutes]` | Manually enable fail-closed raid shield |
| `/antiraid off` | Immediately deactivate raid shield and clear temporary raid IP blocks |
| `/antiraid purge <prefix> [--force]` | Activate raid shield and kick/flag online non-staff accounts matching `<prefix>` |
| `/antiraid unflag <player\|all>` | Remove bot restriction flag from a player or clear all flags |
| `/antiraid unblock <ip\|all>` | Remove an IP from the raid block list or clear all blocked IPs |

### Permissions

| Permission | Default | Description |
|---|:---:|---|
| `tracesentinel.forensics` | `op` | Access `/trace` / `/fp` (still restricted to OP/console while `stealth.op-only-forensics: true`) |
| `tracesentinel.antiraid` | `op` | Access `/antiraid`, receive raid alerts, and bypass chat quarantine/anti-spam |
| `tracesentinel.admin` | `op` | Administrative access including `/trace reload` and `/trace export` (implies `forensics` and `antiraid`) |

## Configuration

`plugins/TraceSentinel/config.yml` is generated with full inline documentation on first launch and can be reloaded live with `/trace reload`. All detection thresholds and windows are tunable per server so no public configuration reveals your server's exact tolerances. Locale files live in `plugins/TraceSentinel/lang/` (`en_US.yml` and `ru_RU.yml` bundled), and custom network rules can be edited in `plugins/TraceSentinel/asn-rules.yml` and `plugins/TraceSentinel/rdns-cities.yml`.

<details>
<summary><b>Configuration sections in <code>config.yml</code></b></summary>

| Section / Key | Purpose |
|---|---|
| `language` | Active translation file (`en_US`, `ru_RU`, or custom locale in `lang/`) |
| `stealth.*` | OP-only cloaking for `/trace` / `/fp` / `/alts`, external IP commands, and custom hidden command lists |
| `forensics.twin-alert-threshold` / `ban-evasion-threshold` | Alert thresholds for high-confidence alt matches and ban-evasion warnings |
| `forensics.collect-mouse-sensitivity` / `collect-resource-pack-cache` | Toggles for mouse-sensitivity profiling and resource-pack cache timing |
| `forensics.pack-anomaly.*` | Custom timing thresholds for spoofed resource-pack apply detection |
| `forensics.surge.*` | Sliding-window duration and fresh-join thresholds for `/20` subnet & ASN surge alerts |
| `forensics.log-timezone` | IANA timezone used for `forensics.log` timestamps |
| `ip-intel.*` | Cache TTL, retry backoff, outbound rate limiting, and custom `asn-rules.yml` / `rdns-cities.yml` paths |
| `ip-intel.geo-rtt.*` | Physical `Geo ↔ RTT` verification; auto-detects server coordinates at startup or uses manual `server-lat` / `server-lon` behind proxies |
| `ip-intel.proxycheck.*` | Quota-governed residential proxy detection with optional API key |
| `discord-webhook.*` | Webhook URL, server display name, and 9 per-event alert toggles (`alt-match`, `ban-evasion`, `vpn-join`, `brand-spoof`, `watchlist`, `raid-activated`, `geo-rtt-mismatch`, `network-surge`, `bot-handshake`) |
| `anti-raid.*` | Pre-login flood limits, new-IP / registration surge triggers, raid shield duration, newbie chat quarantine, and cross-account anti-spam settings |
| `integrations.*` | Toggle or pin `packetevents`, `punishments`, `auth`, `simple-voice-chat`, and `placeholderapi` |

</details>

## Soft-depend integrations & PlaceholderAPI

TraceSentinel runs cleanly with **zero required dependencies** and automatically unlocks deeper signals when these plugins are installed:

| Plugin | Role |
|---|---|
| **[PacketEvents](https://modrinth.com/plugin/packetevents)** *(Recommended)* | Captures pre-join handshake hostname, LoginStart UUID, login packet sequence, true C2S mod channels, and zero-allocation mouse rotation packets |
| **LiteBans / LibertyBans / AdvancedBan / Vanilla** | Enriches profiles with active bans, ban reasons, and historical IPs for instant ban-evasion detection |
| **AuthMe / nLogin / Online-Mode** | Supplies pre-login account registration verification for fail-closed Anti-Raid and registration timestamps |
| **[Simple Voice Chat](https://modrinth.com/plugin/simple-voice-chat)** | Records client voice-mod installation and live connection state as an extra correlation signal |
| **[PlaceholderAPI](https://hangar.papermc.io/HelpChat/PlaceholderAPI)** | Exposes 22 live placeholders under `%tracesentinel_*%` |

<details>
<summary><b>All PlaceholderAPI placeholders (<code>%tracesentinel_*%</code>)</b></summary>

| Placeholder | Output |
|---|---|
| `%tracesentinel_raid_active%` | `true` or `false` |
| `%tracesentinel_raid_remaining%` | Remaining raid shield seconds (`0` when in standby) |
| `%tracesentinel_raid_reason%` | Reason that activated the current raid shield |
| `%tracesentinel_profiles%` | Total forensic profiles loaded |
| `%tracesentinel_cluster_size%` | Connected-component alt cluster size for the player |
| `%tracesentinel_mouse_sens%` | Stabilized mouse sensitivity (e.g. `100%`, or `N/A`) |
| `%tracesentinel_net_class%` | Localized IP network classification for the player |
| `%tracesentinel_blocked_logins%` | Total pre-logins blocked by Anti-Raid |
| `%tracesentinel_blocked_chat%` | Total chat/command spam messages blocked |
| `%tracesentinel_kicked_bots%` | Total raid bots kicked |
| `%tracesentinel_flagged_bots%` | Currently flagged raid bot accounts |
| `%tracesentinel_shadow_muted%` | `true` if player is shadow-muted by a watchlist rule |
| `%tracesentinel_brand%` | Recorded client brand string |
| `%tracesentinel_rtt_min%` | Baseline minimum RTT latency (e.g. `24ms`, or `N/A`) |
| `%tracesentinel_rtt_med%` | Median RTT latency (e.g. `27ms`, or `N/A`) |
| `%tracesentinel_rtt_jitter%` | RTT jitter (e.g. `2ms`, or `N/A`) |
| `%tracesentinel_geo_rtt_status%` | Localized physical Geo ↔ RTT verdict |
| `%tracesentinel_tz_estimate%` | Estimated activity UTC offset (e.g. `UTC+2`, or `N/A`) |
| `%tracesentinel_rdns_city%` | Residential ISP branch city inferred from rDNS |
| `%tracesentinel_handshake_hash%` | Compact hash of login packet sequence |
| `%tracesentinel_login_flags%` | Comma-separated login/resource-pack anomaly flags |
| `%tracesentinel_ip_risk%` | IP proxy risk score (`0–100`, or `N/A`) |

</details>

## Public Developer API

Third-party plugins can query TraceSentinel through the Bukkit `ServicesManager` (or `TraceSentinelAPI.get()`) and listen to custom Bukkit events (`AltMatchDetectedEvent`, `BanEvasionDetectedEvent`, `RaidStateChangeEvent`, `WatchlistTriggeredEvent`):

```java
import com.kasper.tracesentinel.api.TraceSentinelAPI;
import org.bukkit.Bukkit;

TraceSentinelAPI api = Bukkit.getServicesManager().load(TraceSentinelAPI.class);
if (api != null) {
    boolean raidActive = api.isRaidActive();
    int clusterSize = api.getAltCluster(player.getUniqueId()).size();
    api.getMouseSensitivity(player.getUniqueId()).ifPresent(sensPct ->
            getLogger().info(player.getName() + " mouse sensitivity: " + sensPct + "%")
    );
}
```

## Questions and problems

- **Why do my moderators see "Unknown command" when running `/trace`?** By default `stealth.op-only-forensics: true` restricts forensic commands to operators and console to protect sensitive player metadata. Set `stealth.op-only-forensics: false` in `config.yml` if you want non-OP staff with `tracesentinel.forensics` to use `/trace`.
- **Does TraceSentinel work without PacketEvents?** Yes — Anti-Raid, IP/ASN/rDNS intelligence, Geo ↔ RTT checks, punishments/auth hooks, watchlists, dossier exports, Discord alerts, and basic profile correlation all run cleanly with zero dependencies. Installing PacketEvents adds mouse-sensitivity profiling, login sequence signatures, handshake hostnames, and true C2S mod-channel capture.
- **How are siblings playing on the same home Wi-Fi handled?** Simultaneously active accounts on shared home networks are automatically separated by built-in co-online safeguards. You can also permanently separate any pair with `/trace unlink <p1> <p2> siblings`.
- **How do I add regional ISP, CGNAT, VPN, or rDNS-city rules?** Edit `plugins/TraceSentinel/asn-rules.yml` or `plugins/TraceSentinel/rdns-cities.yml` and run `/trace reload`.
- **Found a bug or have an idea?** [Open an issue on GitHub](https://github.com/Shamanalle/trace-sentinel/issues).

## Building

Requires **JDK 21**:

```bash
git clone https://github.com/Shamanalle/trace-sentinel.git
cd trace-sentinel
./gradlew clean :common:test :bukkit:shadowJar
```

The built plugin JAR is placed at `bukkit/build/libs/TraceSentinel-1.1.0.jar`. See [CONTRIBUTING.md](CONTRIBUTING.md) for module layout, rule additions, and testing details.

## License

[MIT](LICENSE).
