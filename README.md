<p align="center"><img src="docs/images/social-preview.png" width="840" alt="TraceSentinel — Biometric alt-account forensics, global IP/ASN intelligence, and fail-closed Anti-Raid for Paper and Purpur"></p>

<p align="center"><b>English</b> · <a href="README.ru.md">Русский</a></p>

<p align="center">Biometric mouse-sensitivity alt forensics, information-theoretic (IDF) client fingerprinting with strict anti-false-positive counter-signals, global IP/ASN intelligence, stealth OP-only commands, and multi-layer fail-closed Anti-Raid for Paper and Purpur (<code>1.20.4 – 26.3</code>).</p>

<p align="center">
<a href="https://github.com/Shamanalle/trace-sentinel/releases"><img src="https://img.shields.io/github/v/release/Shamanalle/trace-sentinel?include_prereleases&logo=github&color=brightgreen" alt="Release"></a>
<a href="#versions-and-files"><img src="https://img.shields.io/badge/Minecraft-1.20.4%20%E2%80%93%2026.3-blue.svg" alt="Minecraft 1.20.4 – 26.3"></a>
<a href="#versions-and-files"><img src="https://img.shields.io/badge/loaders-Paper%20%C2%B7%20Purpur-6d4aff.svg" alt="Loaders"></a>
<a href="https://github.com/Shamanalle/trace-sentinel/actions/workflows/ingame.yml"><img src="https://img.shields.io/badge/in--game_tests-passing-brightgreen.svg" alt="In-game tests"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
</p>

| Biometric Mouse Fingerprinting | Explainable Alt Cluster Graph |
|---|---|
| ![Biometric mouse sensitivity fingerprinting](docs/images/showcase-biometrics.png) | ![Explainable connected-component alt cluster graph](docs/images/showcase-clusters.png) |

| Fail-Closed Anti-Raid Shield | Forensic Dossier & Exports |
|---|---|
| ![Multi-layer fail-closed Anti-Raid shield](docs/images/showcase-antiraid.png) | ![Player forensic dossier and JSON/Markdown exports](docs/images/showcase-dossier.png) |

Traditional IP-check plugins break the moment a banned player toggles a VPN — or worse, falsely flag innocent siblings on shared home Wi-Fi, dormitories, and mobile CGNAT carriers. **TraceSentinel** combines forensic-grade correlation with zero main-thread or Netty blocking:

- **Biometric mouse-sensitivity fingerprinting.** Recovers each player's exact Minecraft sensitivity slider percentage (`0–200%`) using a Maximum-Likelihood grid quantizer that eliminates the classic $2^{1/3}$ harmonic jump (`100% → 143%`) on a zero-allocation `128`-sample ring buffer.
- **IDF alt correlation & three anti-false-positive guarantees.** Weights client traits, `CONFIGURATION`-phase login packet sequences, resource-pack unpack speed, baseline RTT, and adaptive diurnal timezones by live Inverse Document Frequency (IDF) across your server, while `CO-ONLINE >= 60s` separation, `MOBILE_CGNAT` / `VPN_HOSTING` / `RESIDENTIAL_PROXY` discounts, and residential geo/ISP contradiction penalties protect innocent players.
- **Global IP / ASN / rDNS intelligence & physical Geo ↔ RTT check.** Ships with curated US, EU, APAC, and CIS carrier/VPN/Tor/hosting rules (`asn-rules.yml`), a global reverse-DNS ISP branch-city parser (`rdns-cities.yml`), physical Haversine `Geo ↔ RTT` verification with high-jitter lag immunity, quota-governed residential proxy detection (`proxycheck.io v2`), and 30-minute `/20` subnet & ASN fresh-join surge tracking.
- **Protocol & resource-pack anomaly detection.** Captures `CONFIGURATION` login sequence signatures (`CI`, `BR`, `RG`, `KP`, `CE`), detects bot handshake anomalies (`NO_BRAND`, `NO_KNOWN_PACKS`, `BRAND_SPOOF`) with full `< 766` / ViaVersion / Bedrock safety, and flags spoofed instant resource-pack applies (`PACK_FAKE_APPLY` / `PACK_FAST_APPLY`).
- **Stealth OP-only mode, dossier exports & Discord alerts.** Cloaks `/trace`, `/fp`, `/alts`, and external IP commands from non-OP staff as unknown commands, exports structured JSON/Markdown dossiers, and sends asynchronous Discord webhook embeds with `HTTP 429` handling.
- **Multi-layer fail-closed Anti-Raid.** Protects logins before they touch your auth database with an O(1) IP sliding window, a fail-closed `RAID_ACTIVE` gate that lets existing players join freely, newbie chat quarantine, and homoglyph + random-tail cross-account anti-spam.

> **Strictly defensive protocol & network telemetry:** TraceSentinel processes only standard Minecraft network packets, public IP/ASN routing metadata, and server-side gameplay timings for ban-evasion and bot-raid mitigation. It never collects personal data (PII), hardware serials, or client filesystem details, and requires nothing installed on player clients.

## Contents

- [Quick start](#quick-start)
- [Technical deep dive](#technical-deep-dive)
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
2. *(Recommended)* Install [PacketEvents](https://modrinth.com/plugin/packetevents) to unlock pre-join handshake hostnames, true C2S mod channels (`minecraft:brand` / `minecraft:register`), and zero-allocation mouse biometrics. Anti-Raid, IP intelligence, and standard profile checks still work with zero dependencies if PacketEvents is absent.
3. Start the server. Edit `plugins/TraceSentinel/config.yml` (language `en_US` or `ru_RU`, Discord webhook, stealth mode, and thresholds) and run `/trace reload`.
4. Run `/trace profile <player>`, `/trace alts <player>`, `/trace suspects`, or `/antiraid status` from the console or as an operator.

## Technical deep dive

### 1. Biometric Mouse Sensitivity Analyzer (`MouseSensitivityAnalyzer`)
Every Minecraft client quantizes camera pitch changes using the vanilla sensitivity slider formula:

$$\text{step}(\text{pct}) = \left(\frac{\text{pct}}{200.0} \cdot 0.6 + 0.2\right)^3 \cdot 1.2$$

Naive pairwise GCD estimators suffer from the **$2^{1/3}$ harmonic jump** (misclassifying `100%` as `143%`, `70%` as `106%`, `52%` as `83%`, `90%` as `130%`) and corrupt readings during teleports or spyglass zoom.

TraceSentinel solves both:
- **Maximum-Likelihood Grid Quantizer:** Evaluates every integer percentage `0..200%` (plus sub-integer refinement). For a true `100%` player, odd multiples of `0.15°` immediately eliminate the `143%` (`0.30°`) candidate; for a true `143%` player, the largest-step rule locks onto `143%` without collapsing into the `100%` sub-harmonic.
- **Zero-Allocation Hot Path:** Uses a fixed `128`-sample primitive `double[]` ring buffer per online player (`~1.1 KB` RAM, zero allocations per Netty rotation packet).
- **Artifact Rejection & Multi-Session Stabilization:** Automatically discards samples around server teleports, world changes, vehicles, and spyglass zoom, requires `inlierRate >= 0.85`, and stabilizes a player's sensitivity mode across multiple sessions.

### 2. IDF Alt Correlation, Diurnal Timezone & Anti-False-Positive Guarantees (`AltCorrelationEngine`)
Universal defaults (`fabric`, `en_US`, full skin mask `0x7f`, right hand, `100%` sensitivity, server-injected channels) carry almost no identifying entropy. TraceSentinel computes live **Inverse Document Frequency (IDF)** weights across your server corpus so common defaults contribute near zero while rare mod combinations, non-default sensitivity, connect hostnames, `CONFIGURATION` handshake packet sequences, baseline RTT, resource-pack unpack latency (`packApplyMs`), and 1st-join resource-pack PC cache hits drive accurate correlation scores (`0–100%`).

- **Adaptive Diurnal Timezone Estimation (`TimezoneEstimate`):** Correlates each player's 24-hour UTC active-play histogram (`activeHours[24]`) against a diurnal activity curve to infer their probable UTC offset (`UTC-11..UTC+12`) and quiet sleep window. Instead of hardcoding any single region, `CorpusStats` tracks live `timezoneDf` across your server so your server's dominant regional timezone scores `0` while genuinely rare shared timezones add adaptive IDF weight — and `/trace <player>` highlights conflicts (`diff >= 4h` at `>= 50%` confidence) against the IP's UTC offset.

Three built-in **anti-false-positive counter-signals** protect innocent players:
1. **Active `CO-ONLINE >= 60s` Separation:** Two accounts actively playing simultaneously (with real input, not AFK) for `>= 60 seconds` receive a `-45` penalty and a hard `45%` score cap unless deterministically linked via 2FA/Discord/Email. Siblings on the same Wi-Fi are cleanly labeled `CO_ONLINE_SEPARATED`.
2. **Mobile CGNAT, Residential Proxy & VPN/Hosting Pool Discount:** Shared carrier NAT (`MOBILE_CGNAT`), residential proxy relays (`RESIDENTIAL_PROXY`), and public VPN/VPS exit nodes (`VPN_HOSTING`) are heavily discounted (`+12` / `+10` instead of `+42`, with no `<24h` boost) and decay logarithmically as `>= 4` accounts share the same pool.
3. **Residential Geo/ISP Contradiction:** Different countries or distant cities across clean residential ISPs (preferring rDNS branch cities when available) apply `-20` / `-12` counter-evidence — automatically disabled whenever either side uses a VPN, hosting node, residential proxy, or mobile carrier.

Accounts connected by strong edges (`CLUSTER_EDGE_THRESHOLD = 75`, capped at `MAX_CLUSTER_SIZE = 32`) are grouped into **connected-component alt clusters**, surfacing ban-evasion rings even across intermediate throwaway accounts.

### 3. Global IP / ASN / rDNS Intelligence, Geo ↔ RTT Physics & Residential Proxy Detection (`IpIntelClassifier` + `asn-rules.yml` + `rdns-cities.yml`)
- **Worldwide Carrier, Cloud & Tor Ruleset (`asn-rules.yml`):** Ships with curated global ASN, keyword, and reverse-DNS rules covering **US, EU, APAC, and CIS** mobile CGNAT carriers, dynamic residential broadband ISPs, and major VPN/VPS/Tor exit networks. Freely extensible in `plugins/TraceSentinel/asn-rules.yml`.
- **Global rDNS Branch-City Parser (`rdns-cities.yml`):** Extracts residential ISP branch cities across North America, Europe/UK, APAC, and CIS from reverse-DNS hostnames. Short 2–4 letter branch/IATA codes only match when scoped to their corresponding regional ISP domain markers and are always disabled on hosting/VPN hostnames.
- **Physical `Geo ↔ RTT` Verification & High-Jitter Immunity:** Samples `Player.getPing()` every 5 seconds after an 8-second warmup into a bounded ring buffer (`min / med / MAD jitter`, reset on IP change) and validates measured baseline RTT against Haversine distance and optical-fiber propagation speed (`CONSISTENT`, `IMPOSSIBLE_FAST`, `HIGH_OVERHEAD`). High jitter (`jitter > 35 ms`) is recognized as unstable Wi-Fi/cellular lag and never triggers false VPN alerts. Supports one-shot async auto-detection of server node coordinates (`server-location: "auto"`) or manual `server-lat` / `server-lon` behind proxies (TCPShield / Velocity).
- **Residential Proxy Detection (`proxycheck.io v2`) & Surge Tracking:** Primary `ip-api.com` (with `lat/lon/timezone/offset`) + `ipinfo.io` fallback + daily-budgeted `proxycheck.io v2` lookup (`85/day` free, `900/day` keyed; forced on manual `/trace ip <target>`). Clean `proxy="no"` responses with generic `"Residential"` / `"Business"` / `"Wireless"` types are never stored as proxy types or misclassified as `RESIDENTIAL_PROXY`. Bounded 30-minute `/20` subnet & ASN surge trackers alert staff when waves of fresh accounts arrive from one network.

### 4. Login Sequence Signatures, Pack Unpack Anomalies, SQLite WAL & Webhooks
- **Login `CONFIGURATION` Signature & Pack Unpack Detector:** Captures client packet order during the `CONFIGURATION` phase (`CLIENT_SETTINGS`, `PLUGIN_MESSAGE`, `SELECT_KNOWN_PACKS`, `CONFIGURATION_END_ACK`) into `handshakeSeq` + 8-char SHA-256 `handshakeSeqHash`, flags `NO_BRAND`, `NO_KNOWN_PACKS` (safely gated to protocol `>= 766` and non-Bedrock clients), `BRAND_SPOOF`, and spoofed instant resource-pack unpacks (`PACK_FAKE_APPLY` / `PACK_FAST_APPLY`, configurable in `config.yml`).
- **Dedicated Writer Thread & Zero-Loss Migration:** `ForensicsStore` runs SQLite in WAL mode on a single dedicated daemon thread (`TraceSentinel-ForensicsDb`) backed by bounded queues (`ArrayBlockingQueue` `2048`/`512`) with strict profile limits (`256` channels, max length `96`), async `RandomAccessFile` log tailing, and idempotent `v1.0.0 → v1.1.0` schema auto-migration (`PRAGMA table_info` + `ALTER TABLE`).
- **Forensic Exports & Discord Webhooks:** `/trace export <player> [json|md]` writes structured JSON (`schemaVersion 1.1`) or Markdown dossiers including RTT/Geo verdicts, timezone estimates, handshake signatures, rDNS cities, and proxy risk scores. Asynchronous Discord webhook embeds support `HTTP 429 Retry-After` backoff across 9 configurable alert types.

### 5. Stealth OP-Only Forensics Mode
With `stealth.op-only-forensics: true` (default), `/trace`, `/fp`, `/alts`, and optional external IP commands (`/dupeip`, `/ipreport`, `/iphistory`, `/geoip`) are stripped from `PlayerCommandSendEvent` tab-completion and intercepted on `PlayerCommandPreprocessEvent` as a standard unknown command for non-OP players and lower-tier staff — keeping forensic operations invisible to leaks or compromised moderators.

### 6. Multi-Layer Fail-Closed Anti-Raid (`AntiRaidManager` + `AntiRaidCore`)
- **Fail-Closed `RAID_ACTIVE` Gate:** On `AsyncPlayerPreLoginEvent`, surges of distinct new IPs or mass registrations automatically activate raid shield mode. Existing players pass through freely via a 5-minute positive / 30-second negative registration TTL cache, while new/unregistered connections are rejected fail-closed (even under auth DB pressure), with automatic wave extension up to 30 minutes.
- **O(1) Pre-Login Flood Protection:** Constant-time per-IP sliding windows (`IpWindowCounter`) shed brute-force flooders before touching your authentication database.
- **Newbie Chat Quarantine & Homoglyph Cross-Account Anti-Spam:** Soft delay + movement requirement for freshly registered accounts, instant blocked-symbol filtering, and cross-account spam detection across chat and monitored commands (`/msg`, `/tell`, `/me`, `/mail`, etc.) that normalizes Cyrillic/Latin homoglyphs, strips color codes, and catches randomized-tail spam.

## Versions and files

| Platform | Minecraft | File | Java | Notes |
|---|---|---|---|---|
| **Paper / Purpur** | `1.20.4 – 26.3` | `TraceSentinel-….jar` | 21+ | Zero required dependencies; [PacketEvents](https://modrinth.com/plugin/packetevents) recommended for mouse biometrics & C2S mod channels |

- **Server-only plugin:** vanilla and modded clients join normally without installing anything.
- **Pure-Java `:common` core:** the correlation, biometrics, IP intel, SQLite WAL store, Anti-Raid core, dossier exporter, and webhook engine have zero Bukkit imports.

## Commands and permissions

### Forensics (`/trace`, aliases: `/fp`, `/fingerprint`, `/fcheck`, `/tracesentinel`)

| Command | Description |
|---|---|
| `/trace profile <player>` | Full player dossier (IP, rDNS city, ASN, RTT & Geo check, estimated timezone, handshake signature, mods, mouse sensitivity, pack cache, cluster) |
| `/trace alts <player> [all]` | Connected-component alt cluster and ranked correlation scores |
| `/trace compare <p1> <p2>` | Detailed supporting signals and anti-FP counter-signals for a pair |
| `/trace suspects [limit]` | Server-wide leaderboard of high-probability alt pairs (`>= 55%`) |
| `/trace search <key:value>` | Search across all profiles (`ip:`, `subnet:`, `asn:`, `mod:`, `brand:`, `host:`, `sens:`, `hash:`, `hs:`, `handshake:`, `city:`, `rdns:`) |
| `/trace link <p1> <p2> [reason\|clear]` | Manually confirm two accounts as the same person (or clear override) |
| `/trace unlink <p1> <p2> [reason\|clear]` | Manually mark two accounts as different people (e.g., family/siblings) |
| `/trace ip <player\|ip>` | Deep IP geolocation, rDNS city, ASN, residential proxy risk, surge status & Geo-RTT check |
| `/trace recent [limit]` | Most recent joins with spoof/VPN/cache indicators |
| `/trace log [lines]` | Async tail of `forensics.log` |
| `/trace watch list\|add\|remove ...` | Manage watchlist rules (`nick:`, `ip:`, `subnet:`, `asn:`, `mod:`, `hash:`) with `alert`, `mute` (shadow-mute), or `kick` |
| `/trace export <player> [json\|md]` | Export a full dossier to JSON or Markdown |
| `/trace reload` | Reload `config.yml`, custom `asn-rules.yml`, and active language file |

### Anti-Raid (`/antiraid`, alias: `/ar`)

| Command | Description |
|---|---|
| `/antiraid status` | Active raid state, remaining shield time, blocked logins/chat, kicked bots, and flagged IP counters |
| `/antiraid on [minutes]` | Manually enable fail-closed raid shield (`1–180` minutes, default `10`) |
| `/antiraid off` | Immediately deactivate raid shield and clear temporary raid IP blocks |
| `/antiraid purge <prefix> [--force]` | Activate raid shield and kick/flag all online non-staff accounts matching `<prefix>` |
| `/antiraid unflag <player\|all>` | Remove bot restriction flag from a player or clear all flags |
| `/antiraid unblock <ip\|all>` | Remove an IP from the raid block list or clear all blocked IPs |

### Permissions

| Permission | Default | Description |
|---|:---:|---|
| `tracesentinel.forensics` | `op` | Access `/trace` / `/fp` (still restricted to OP/console while `stealth.op-only-forensics: true`) |
| `tracesentinel.antiraid` | `op` | Access `/antiraid`, receive raid alerts, and bypass chat quarantine/anti-spam |
| `tracesentinel.admin` | `op` | Administrative access including `/trace reload` and `/trace export` (implies `forensics` and `antiraid`) |

## Configuration

`plugins/TraceSentinel/config.yml` is generated on first launch and can be reloaded live with `/trace reload`. Locale files live in `plugins/TraceSentinel/lang/` (`en_US.yml` and `ru_RU.yml` bundled), and custom ASN/rDNS rules can be placed in `plugins/TraceSentinel/asn-rules.yml`.

<details>
<summary><b>Key settings in <code>config.yml</code></b></summary>

| Section / Key | Default | Description |
|---|---|---|
| `language` | `"en_US"` | Active translation file (`en_US`, `ru_RU`, or custom locale in `lang/`) |
| `stealth.op-only-forensics` | `true` | Restricts `/trace` / `/fp` / `/alts` to OP and console, hiding them from non-OP tab-complete and returning unknown command |
| `stealth.hide-external-ip-commands` | `true` | Also cloaks `/dupeip`, `/ipreport`, `/iphistory`, `/geoip` from non-OP players |
| `stealth.extra-hidden-commands` | `[]` | Additional command labels (without `/`) to cloak from non-OP players |
| `forensics.twin-alert-threshold` | `80` | Minimum correlation score (`60–100`) for a high-confidence alt alert |
| `forensics.ban-evasion-threshold` | `70` | Minimum correlation score (`55–95`) for a ban-evasion alert against a banned peer |
| `forensics.collect-mouse-sensitivity` | `true` | Capture biometric mouse sensitivity via PacketEvents rotation packets |
| `forensics.collect-resource-pack-cache` | `true` | Measure resource-pack timing to detect 1st-join PC cache hits |
| `forensics.pack-anomaly.*` | `10 ms` / `35 ms` | Thresholds for `PACK_FAKE_APPLY` and `PACK_FAST_APPLY` unpack anomaly detection |
| `forensics.surge.*` | `30 min` / `4` accts | Sliding window and fresh-join threshold for `/20` subnet & ASN surge alerts |
| `forensics.log-timezone` | `"UTC"` | IANA timezone used in `forensics.log` timestamps |
| `ip-intel.cache-ttl-days` | `7` | Days to cache successful IP intelligence lookups in SQLite |
| `ip-intel.retry-failed-minutes` | `5` | Retry backoff for failed lookups (failures are never cached for 24h) |
| `ip-intel.requests-per-minute` / `burst-capacity` | `30` / `10` | Token-bucket outbound rate limiter |
| `ip-intel.custom-asn-rules-file` | `"asn-rules.yml"` | Optional custom ASN/rDNS file inside `plugins/TraceSentinel/` |
| `ip-intel.custom-rdns-cities-file` | `"rdns-cities.yml"` | Optional custom global rDNS branch-city parser ruleset |
| `ip-intel.geo-rtt.*` | `enabled: true`, `"auto"` | Physical `Geo ↔ RTT` check; auto-detects server coordinates at startup or uses manual `server-lat` / `server-lon` behind proxies |
| `ip-intel.proxycheck.*` | `enabled: true`, `85` / `900` | Quota-governed `proxycheck.io v2` residential proxy detector with optional API key |
| `discord-webhook.*` | `enabled: false` | Webhook URL, server name, and 9 per-event toggles (`alt-match`, `ban-evasion`, `vpn-join`, `brand-spoof`, `watchlist`, `raid-activated`, `geo-rtt-mismatch`, `network-surge`, `bot-handshake`) |
| `anti-raid.new-ip-window-seconds` / `new-ip-threshold` | `15` / `5` | Distinct unregistered IP surge trigger for automatic `RAID_ACTIVE` |
| `anti-raid.per-ip-prelogin-threshold` | `6` | O(1) per-IP pre-login flood guard before auth DB lookups |
| `anti-raid.register-window-seconds` / `register-threshold` | `20` / `4` | Mass registration surge trigger for automatic `RAID_ACTIVE` |
| `anti-raid.raid-duration-minutes` | `10` | Automatic shield duration (auto-extends up to 30 min during active waves) |
| `anti-raid.newbie-chat-delay-seconds` / `newbie-min-move-blocks` | `20` / `2.0` | Fresh-join chat quarantine duration and minimum movement distance |
| `anti-raid.cross-account-spam-*` | `15s` / `20` chars / `3` accts | Homoglyph & random-tail cross-account spam detection window and thresholds |
| `integrations.*` | `auto` / `true` | Toggle or pin `packetevents`, `punishments`, `auth`, `simple-voice-chat`, and `placeholderapi` |

</details>

## Soft-depend integrations & PlaceholderAPI

TraceSentinel runs cleanly with **zero required dependencies** and automatically unlocks deeper signals when these plugins are installed:

| Plugin | Role |
|---|---|
| **[PacketEvents](https://modrinth.com/plugin/packetevents)** *(Recommended)* | Captures pre-join handshake hostname, LoginStart UUID, true C2S `minecraft:brand` & `minecraft:register` channels, and zero-allocation mouse rotation packets |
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
| `%tracesentinel_rtt_jitter%` | MAD RTT jitter (e.g. `2ms`, or `N/A`) |
| `%tracesentinel_geo_rtt_status%` | Localized physical Geo ↔ RTT verdict |
| `%tracesentinel_tz_estimate%` | Estimated activity UTC offset (e.g. `UTC+2`, or `N/A`) |
| `%tracesentinel_rdns_city%` | Residential ISP branch city inferred from rDNS |
| `%tracesentinel_handshake_hash%` | 8-character SHA-256 hash of login packet sequence |
| `%tracesentinel_login_flags%` | Comma-separated login/resource-pack anomaly flags |
| `%tracesentinel_ip_risk%` | `proxycheck.io` IP risk score (`0–100`, or `N/A`) |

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
- **Does TraceSentinel work without PacketEvents?** Yes — Anti-Raid, IP/ASN intelligence, punishments/auth hooks, watchlists, dossier exports, Discord alerts, and basic profile correlation all run cleanly with zero dependencies. Installing PacketEvents adds mouse-sensitivity biometrics, handshake hostnames, and true C2S mod-channel capture.
- **How are siblings playing on the same home Wi-Fi handled?** Two accounts actively playing simultaneously for `>= 60 seconds` trigger `CO_ONLINE_SEPARATED` (`-45` penalty and a `45%` cap). You can also permanently separate a pair with `/trace unlink <p1> <p2> siblings`.
- **How do I add regional ISP, CGNAT, or VPN rules?** Create or edit `plugins/TraceSentinel/asn-rules.yml` and run `/trace reload`.
- **Found a bug or have an idea?** [Open an issue on GitHub](https://github.com/Shamanalle/trace-sentinel/issues).

## Building

Requires **JDK 21**:

```bash
git clone https://github.com/Shamanalle/trace-sentinel.git
cd trace-sentinel
./gradlew clean :common:test :bukkit:shadowJar
```

The built plugin JAR is placed at `bukkit/build/libs/TraceSentinel-1.1.0.jar`. See [CONTRIBUTING.md](CONTRIBUTING.md) for module layout, ASN rule additions, and testing details.

## License

[MIT](LICENSE).
